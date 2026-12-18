package archive

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebIdentityExchangeAndCache(t *testing.T) {
	var calls atomic.Int32
	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		r.ParseForm()
		if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("WebIdentityToken") != "eyJ.token" ||
			r.Form.Get("RoleArn") != "arn:aws:iam::111122223333:role/tenantgate" {
			http.Error(w, "bad request", 400)
			return
		}
		fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>tok%d</SessionToken>
<Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
			calls.Load(), now.Add(time.Hour).Format(time.RFC3339))
	}))
	defer sts.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte("eyJ.token\n"), 0o600)

	w := &WebIdentity{RoleARN: "arn:aws:iam::111122223333:role/tenantgate", TokenFile: tokenFile,
		STSEndpoint: sts.URL, Client: sts.Client(), Now: func() time.Time { return now }}
	c, err := w.Get()
	if err != nil || c.AccessKeyID != "ASIATEMP" || c.SessionToken != "tok1" {
		t.Fatalf("got %+v, %v", c, err)
	}
	w.Get()
	if calls.Load() != 1 {
		t.Fatal("credentials should be cached until near expiry")
	}
	now = now.Add(56 * time.Minute) // inside the 5-minute refresh window
	c, _ = w.Get()
	if calls.Load() != 2 || c.SessionToken != "tok2" {
		t.Fatalf("credentials should refresh before expiry (calls=%d)", calls.Load())
	}
}
