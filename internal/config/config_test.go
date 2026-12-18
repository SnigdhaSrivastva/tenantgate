package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load("../../deploy/config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tenants) != 2 || len(c.Upstreams) != 2 {
		t.Fatalf("unexpected example config: %+v", c)
	}
}

func TestValidationErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"tenants":[{"id":"a","key_sha256":["short"]},{"id":"a","key_sha256":[]}],"upstreams":[]}`), 0o600)
	_, err := Load(p)
	for _, want := range []string{"64 hex", "duplicate tenant", "no keys", "at least one upstream"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error containing %q, got %v", want, err)
		}
	}
	os.WriteFile(p, []byte(`{"tenants":[],"upstreams":[],"surprise":1}`), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("unknown fields must be rejected, got %v", err)
	}
}
