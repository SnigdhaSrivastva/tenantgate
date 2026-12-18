package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainAppendVerifyAndResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Record{Tenant: "acme", Model: "m", CostUSD: 0.5, Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen: chain resumes and replay sees every record.
	var replayed float64
	l2, err := Open(path, func(r Record) { replayed += r.CostUSD })
	if err != nil {
		t.Fatal(err)
	}
	if replayed != 1.5 {
		t.Fatalf("replayed spend = %v, want 1.5", replayed)
	}
	r, _ := l2.Append(Record{Tenant: "acme"})
	if r.Seq != 4 {
		t.Fatalf("seq after resume = %d, want 4", r.Seq)
	}
	l2.Close()

	f, _ := os.Open(path)
	res, err := Verify(f)
	f.Close()
	if err != nil || res.Records != 4 {
		t.Fatalf("verify: records=%d err=%v", res.Records, err)
	}
}

func TestTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, _ := Open(path, nil)
	l.Append(Record{Tenant: "acme", CostUSD: 1})
	l.Append(Record{Tenant: "acme", CostUSD: 2})
	l.Close()

	b, _ := os.ReadFile(path)
	tampered := strings.Replace(string(b), `"cost_usd":2`, `"cost_usd":0.01`, 1)
	if _, err := Verify(strings.NewReader(tampered)); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("expected modification to be detected, got %v", err)
	}

	lines := strings.SplitN(string(b), "\n", 2)
	if _, err := Verify(strings.NewReader(lines[1])); err == nil {
		t.Fatal("expected deletion of first record to be detected")
	}

	os.WriteFile(path, []byte(tampered), 0o600)
	if _, err := Open(path, nil); err == nil {
		t.Fatal("Open must refuse to append to a corrupt log")
	}
}
