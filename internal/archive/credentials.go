package archive

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// WebIdentity exchanges a Kubernetes service-account token for temporary AWS
// credentials (IRSA / EKS Pod Identity webhook). No long-lived keys exist in
// the cluster; credentials are cached and refreshed 5 minutes before expiry.
type WebIdentity struct {
	RoleARN     string
	TokenFile   string
	STSEndpoint string // e.g. https://sts.us-east-1.amazonaws.com (a VPC endpoint in private installs)
	Client      *http.Client
	Now         func() time.Time

	mu      sync.Mutex
	cached  Credentials
	expires time.Time
}

type assumeRoleResponse struct {
	Result struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"Credentials"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
}

func (w *WebIdentity) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Get returns cached credentials or fetches fresh ones.
func (w *WebIdentity) Get() (Credentials, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cached.AccessKeyID != "" && w.now().Before(w.expires.Add(-5*time.Minute)) {
		return w.cached, nil
	}
	token, err := os.ReadFile(filepath.Clean(w.TokenFile)) // #nosec G304 -- path injected by the EKS pod identity webhook
	if err != nil {
		return Credentials{}, fmt.Errorf("web identity token: %w", err)
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {w.RoleARN},
		"RoleSessionName":  {"tenantgate-archiver"},
		"WebIdentityToken": {strings.TrimSpace(string(token))},
		"DurationSeconds":  {"3600"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.STSEndpoint, "/")+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := w.Client.Do(req) // this call is authenticated by the signed OIDC token itself
	if err != nil {
		return Credentials{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("sts: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var out assumeRoleResponse
	if err := xml.Unmarshal(body, &out); err != nil {
		return Credentials{}, fmt.Errorf("sts response: %w", err)
	}
	c := out.Result.Credentials
	if c.AccessKeyID == "" {
		return Credentials{}, errors.New("sts returned no credentials")
	}
	w.cached = Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}
	w.expires = c.Expiration
	return w.cached, nil
}

// DefaultCredentials prefers IRSA (AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE)
// and falls back to static environment credentials (MinIO, on-prem stores).
func DefaultCredentials(client *http.Client, region string) func() (Credentials, error) {
	role, tokenFile := os.Getenv("AWS_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
	if role != "" && tokenFile != "" {
		sts := os.Getenv("AWS_STS_ENDPOINT")
		if sts == "" {
			sts = "https://sts." + region + ".amazonaws.com"
		}
		w := &WebIdentity{RoleARN: role, TokenFile: tokenFile, STSEndpoint: sts, Client: client}
		return w.Get
	}
	return EnvCredentials
}
