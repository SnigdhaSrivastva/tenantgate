package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// Checkpoint anchors the chain head at a point in time.
type Checkpoint struct {
	Replica string    `json:"replica"`
	Seq     uint64    `json:"seq"`
	Hash    string    `json:"hash"`
	Time    time.Time `json:"time"`
}

type state struct {
	Offset   int64  `json:"offset"`
	LastSeq  uint64 `json:"last_seq"`
	LastHash string `json:"last_hash"`
}

// Store is the object-storage dependency (S3 in production, fakes in tests).
type Store interface {
	Put(ctx context.Context, key string, body []byte, contentType string) error
}

// Archiver uploads new audit-log bytes as segments and writes a checkpoint
// after each segment. Progress is persisted next to the log so a restart
// resumes instead of re-uploading.
type Archiver struct {
	Store   Store
	Path    string // audit log path
	Prefix  string // object key prefix, e.g. "audit"
	Replica string
	Log     *slog.Logger
	Now     func() time.Time
}

func (a *Archiver) statePath() string { return a.Path + ".archive-state.json" }

func (a *Archiver) load() state {
	var st state
	b, err := os.ReadFile(filepath.Clean(a.statePath())) // #nosec G304 -- derived from operator-configured audit path
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func (a *Archiver) save(st state) error {
	b, _ := json.Marshal(st)
	tmp := a.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.statePath()) // atomic replace
}

// Sync uploads any complete records written since the last successful sync.
// It returns the number of records shipped.
func (a *Archiver) Sync(ctx context.Context) (int, error) {
	st := a.load()
	f, err := os.Open(filepath.Clean(a.Path)) // #nosec G304 -- operator-configured audit path
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if info.Size() < st.Offset {
		return 0, fmt.Errorf("audit log shrank (size %d < archived offset %d): possible truncation", info.Size(), st.Offset)
	}
	if _, err := f.Seek(st.Offset, io.SeekStart); err != nil {
		return 0, err
	}
	chunk, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return 0, err
	}
	// Ship only complete lines; a record being appended right now waits for next time.
	end := bytes.LastIndexByte(chunk, '\n')
	if end < 0 {
		return 0, nil
	}
	chunk = chunk[:end+1]

	var first, last struct {
		Seq      uint64 `json:"seq"`
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash"`
	}
	lines := bytes.Split(bytes.TrimRight(chunk, "\n"), []byte("\n"))
	if err := json.Unmarshal(lines[0], &first); err != nil {
		return 0, fmt.Errorf("segment start: %w", err)
	}
	if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil {
		return 0, fmt.Errorf("segment end: %w", err)
	}
	if st.LastHash != "" && first.PrevHash != st.LastHash {
		return 0, errors.New("audit chain does not continue from the last archived checkpoint")
	}

	segKey := fmt.Sprintf("%s/%s/segments/%012d-%012d.jsonl", a.Prefix, a.Replica, first.Seq, last.Seq)
	if err := a.Store.Put(ctx, segKey, chunk, "application/x-ndjson"); err != nil {
		return 0, err
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	cp, _ := json.Marshal(Checkpoint{Replica: a.Replica, Seq: last.Seq, Hash: last.Hash, Time: now().UTC()})
	cpKey := fmt.Sprintf("%s/%s/checkpoints/%012d.json", a.Prefix, a.Replica, last.Seq)
	if err := a.Store.Put(ctx, cpKey, cp, "application/json"); err != nil {
		return 0, err
	}
	st = state{Offset: st.Offset + int64(len(chunk)), LastSeq: last.Seq, LastHash: last.Hash}
	return len(lines), a.save(st)
}

// Run syncs every interval and once more when ctx is cancelled (shutdown).
func (a *Archiver) Run(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	sync := func(c context.Context) {
		n, err := a.Sync(c)
		if err != nil {
			onErr(err)
			a.Log.Warn("audit archive failed", "err", err)
		} else if n > 0 {
			a.Log.Info("audit archived", "records", n)
		}
	}
	for {
		select {
		case <-t.C:
			c, cancel := context.WithTimeout(ctx, time.Minute)
			sync(c)
			cancel()
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			sync(c)
			cancel()
			return
		}
	}
}

// EnvCredentials reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
// AWS_SESSION_TOKEN on every call so rotated secrets are picked up.
func EnvCredentials() (Credentials, error) {
	c := Credentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return c, errors.New("archive: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set")
	}
	return c, nil
}
