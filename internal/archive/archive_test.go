package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/audit"
)

var (
	fixedNow  = time.Date(2026, 12, 18, 6, 30, 0, 0, time.UTC)
	testCreds = Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
)

// Expected values were produced by botocore's S3SigV4Auth for identical inputs.
func TestSignMatchesBotocore(t *testing.T) {
	cases := []struct {
		url, body, token, ctype, checksum, want string
	}{
		{
			url:  "https://tg-audit.s3.us-east-1.amazonaws.com/audit/pod-0/segments/000001-000002.jsonl",
			body: "{\"seq\":1}\n",
			want: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261218/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=26717772be6283441d79e487d8edaa10da4e072cae5ac0f2404e5ee8d814ae04",
		},
		{
			url: "http://minio:9000/tg-audit/audit/pod%200/checkpoints/00000002.json", body: `{"seq":2}`,
			token: "SESSIONTOKEN", ctype: "application/json", checksum: "abc=",
			want: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261218/us-east-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=b19616783cf2a32bc30e26665d70c7769bd994ca5c85f33f8482c9b1aaa5c0df",
		},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(http.MethodPut, c.url, strings.NewReader(c.body))
		if c.ctype != "" {
			req.Header.Set("Content-Type", c.ctype)
		}
		if c.checksum != "" {
			req.Header.Set("X-Amz-Checksum-Sha256", c.checksum)
		}
		sum := sha256.Sum256([]byte(c.body))
		creds := testCreds
		creds.SessionToken = c.token
		Sign(req, hex.EncodeToString(sum[:]), creds, "us-east-1", "s3", fixedNow)
		if got := req.Header.Get("Authorization"); got != c.want {
			t.Errorf("signature mismatch for %s\n got %s\nwant %s", c.url, got, c.want)
		}
	}
}

func TestURIEncode(t *testing.T) {
	if got := uriEncode("audit/pod 0/a+b=c~d.json", true); got != "audit/pod%200/a%2Bb%3Dc~d.json" {
		t.Fatal(got)
	}
}

// fakeS3 records objects and checks the request carries a valid checksum.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    bool
}

func (f *fakeS3) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if f.fail {
			http.Error(w, "<Error><Code>SlowDown</Code></Error>", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		if r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("unsigned or mismatched upload for %s", r.URL.Path)
		}
		f.mu.Lock()
		f.objects[r.URL.Path] = body
		f.mu.Unlock()
	}
}

func TestArchiverSegmentsCheckpointsAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	al, _ := audit.Open(logPath, nil)
	for i := 0; i < 3; i++ {
		al.Append(audit.Record{Tenant: "acme", CostUSD: 0.1})
	}

	fs := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fs.handler(t))
	defer srv.Close()
	store := &S3{Endpoint: srv.URL, Bucket: "tg-audit", Region: "us-east-1", PathStyle: true,
		Creds: func() (Credentials, error) { return testCreds, nil }, Client: srv.Client()}
	a := &Archiver{Store: store, Path: logPath, Prefix: "audit", Replica: "tenantgate-0", Now: func() time.Time { return fixedNow }}
	ctx := context.Background()

	if n, err := a.Sync(ctx); err != nil || n != 3 {
		t.Fatalf("first sync: n=%d err=%v", n, err)
	}
	if n, _ := a.Sync(ctx); n != 0 {
		t.Fatalf("nothing new: n=%d", n)
	}
	al.Append(audit.Record{Tenant: "acme", CostUSD: 0.2})
	fs.fail = true
	if _, err := a.Sync(ctx); err == nil {
		t.Fatal("expected error while object store is failing")
	}
	fs.fail = false
	// A new archiver instance (pod restart) resumes from persisted state.
	b := &Archiver{Store: store, Path: logPath, Prefix: "audit", Replica: "tenantgate-0", Now: a.Now}
	if n, err := b.Sync(ctx); err != nil || n != 1 {
		t.Fatalf("resume: n=%d err=%v", n, err)
	}
	al.Close()

	seg1 := fs.objects["/tg-audit/audit/tenantgate-0/segments/000000000001-000000000003.jsonl"]
	seg2 := fs.objects["/tg-audit/audit/tenantgate-0/segments/000000000004-000000000004.jsonl"]
	if seg1 == nil || seg2 == nil {
		t.Fatalf("segments missing; have %v", keys(fs.objects))
	}
	// Concatenated segments form a valid chain identical to the local log.
	joined := append(append([]byte{}, seg1...), seg2...)
	if res, err := audit.Verify(bytes.NewReader(joined)); err != nil || res.Records != 4 {
		t.Fatalf("archived chain invalid: %v", err)
	}
	local, _ := os.ReadFile(logPath)
	if !bytes.Equal(local, joined) {
		t.Fatal("archived bytes differ from local log")
	}
	var cp Checkpoint
	json.Unmarshal(fs.objects["/tg-audit/audit/tenantgate-0/checkpoints/000000000004.json"], &cp)
	if cp.Seq != 4 || len(cp.Hash) != 64 {
		t.Fatalf("bad checkpoint %+v", cp)
	}

	// A log rewritten from scratch (valid chain, different content) fails the anchored checkpoint.
	forged := filepath.Join(dir, "forged.log")
	fl, _ := audit.Open(forged, nil)
	for i := 0; i < 4; i++ {
		fl.Append(audit.Record{Tenant: "acme", CostUSD: 0.0001})
	}
	fl.Close()
	ff, _ := os.Open(forged)
	defer ff.Close()
	if _, err := audit.VerifyCheckpoint(ff, cp.Seq, cp.Hash); err == nil {
		t.Fatal("rewritten chain must not match the externally anchored checkpoint")
	}
	lf, _ := os.Open(logPath)
	defer lf.Close()
	if _, err := audit.VerifyCheckpoint(lf, cp.Seq, cp.Hash); err != nil {
		t.Fatalf("genuine log must match checkpoint: %v", err)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
