// Package audit writes a tamper-evident, append-only log of every gateway call.
//
// Each record carries the SHA-256 of the previous record, forming a hash chain.
// Editing, deleting or reordering any line breaks every hash after it, which
// `tenantgate audit verify` detects. This gives auditors (SOC 2 CC7.2, CC4.1)
// integrity evidence without needing a separate WORM store, and the same file
// doubles as the source of truth for rebuilding per-tenant spend.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

type Record struct {
	Seq          uint64    `json:"seq"`
	Time         time.Time `json:"time"`
	RequestID    string    `json:"request_id"`
	TraceID      string    `json:"trace_id,omitempty"`
	Tenant       string    `json:"tenant"`
	Model        string    `json:"model"`
	Upstream     string    `json:"upstream,omitempty"`
	Status       int       `json:"status"`
	Outcome      string    `json:"outcome"` // ok | rate_limited | budget_exceeded | forbidden | upstream_error
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	LatencyMS    int64     `json:"latency_ms"`
	PrevHash     string    `json:"prev_hash"`
	Hash         string    `json:"hash"`
}

// digest hashes the record with Hash cleared. encoding/json emits struct fields
// in declaration order, so the encoding is deterministic.
func digest(r Record) (string, error) {
	r.Hash = ""
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

type Logger struct {
	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	seq  uint64
	prev string
}

// Open appends to path, resuming the chain from the last valid record.
// The replay callback (may be nil) receives every existing record, which is how
// budgets are rebuilt after a restart.
func Open(path string, replay func(Record)) (*Logger, error) {
	l := &Logger{prev: genesis}
	path = filepath.Clean(path)
	// #nosec G304 -- the audit path is operator configuration (env var), not request input.
	if f, err := os.Open(path); err == nil {
		res, err := scan(f, replay)
		_ = f.Close() // read-only handle
		if err != nil {
			return nil, fmt.Errorf("audit log %s is corrupt, refusing to append: %w", path, err)
		}
		l.seq, l.prev = res.lastSeq, res.lastHash
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- see above
	if err != nil {
		return nil, err
	}
	l.f, l.w = f, bufio.NewWriter(f)
	return l, nil
}

// Append seals and writes r. It fsyncs so an acknowledged request is never lost.
func (l *Logger) Append(r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	r.Seq, r.PrevHash = l.seq, l.prev
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	h, err := digest(r)
	if err != nil {
		return r, err
	}
	r.Hash = h
	b, _ := json.Marshal(r)
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return r, err
	}
	if err := l.w.Flush(); err != nil {
		return r, err
	}
	if err := l.f.Sync(); err != nil {
		return r, err
	}
	l.prev = h
	return r, nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.w.Flush(), l.f.Close())
}

type Result struct {
	Records  int
	lastSeq  uint64
	lastHash string
}

// Verify checks the whole chain and returns the number of valid records.
func Verify(r io.Reader) (Result, error) { return scan(r, nil) }

func scan(r io.Reader, each func(Record)) (Result, error) {
	res := Result{lastHash: genesis}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return res, fmt.Errorf("line %d: invalid JSON: %w", line, err)
		}
		if rec.Seq != res.lastSeq+1 {
			return res, fmt.Errorf("line %d: sequence gap (want %d, got %d)", line, res.lastSeq+1, rec.Seq)
		}
		if rec.PrevHash != res.lastHash {
			return res, fmt.Errorf("line %d: chain broken (prev_hash mismatch)", line)
		}
		want, err := digest(rec)
		if err != nil {
			return res, err
		}
		if want != rec.Hash {
			return res, fmt.Errorf("line %d: record was modified (hash mismatch)", line)
		}
		if each != nil {
			each(rec)
		}
		res.Records++
		res.lastSeq, res.lastHash = rec.Seq, rec.Hash
	}
	return res, sc.Err()
}

// VerifyCheckpoint checks the chain and that record seq has exactly the hash
// anchored externally (e.g. in object storage with Object Lock). A log that was
// rewritten from scratch can be internally consistent yet fail this check.
func VerifyCheckpoint(r io.Reader, seq uint64, hash string) (Result, error) {
	found := false
	res, err := scan(r, func(rec Record) {
		if rec.Seq == seq {
			found = rec.Hash == hash
		}
	})
	if err != nil {
		return res, err
	}
	if res.lastSeq < seq {
		return res, fmt.Errorf("log ends at seq %d, before checkpoint seq %d (records missing)", res.lastSeq, seq)
	}
	if !found {
		return res, fmt.Errorf("record %d does not match the anchored checkpoint hash: log was rewritten", seq)
	}
	return res, nil
}
