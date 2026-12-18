// Package archive ships the audit log to S3-compatible object storage (AWS S3,
// MinIO, Ceph, on-prem appliances) and anchors chain checkpoints outside the pod.
//
// The hash chain already detects edits to a local log, but an attacker with
// disk access could rewrite the whole chain from scratch. Uploading each new
// segment plus a checkpoint {seq, hash} to a bucket with S3 Object Lock
// (compliance-mode retention) makes that detectable too: the rewritten chain
// will not reproduce the anchored hashes. `tenantgate audit verify -checkpoint`
// checks a log against an anchored checkpoint.
//
// AWS Signature V4 is implemented on the standard library and verified against
// botocore's reference signatures in the tests.
package archive

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are static or temporary (session token) AWS credentials.
type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// uriEncode implements the SigV4 URI encoding (RFC 3986 unreserved characters
// are kept; everything else is %XX), optionally keeping '/'.
func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Sign adds SigV4 headers to req. payloadHash is the hex SHA-256 of the body.
// It signs host, content-type and every x-amz-* header, like the AWS SDKs.
func Sign(req *http.Request, payloadHash string, c Credentials, region, service string, now time.Time) {
	t := now.UTC()
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}

	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			headers[lk] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")

	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			qs = append(qs, uriEncode(k, false)+"="+uriEncode(v, false))
		}
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, path, strings.Join(qs, "&"), canonHeaders.String(), signed, payloadHash}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	k := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.AccessKeyID, scope, signed, sig))
}

// S3 is a minimal PutObject client for AWS S3 and S3-compatible stores.
type S3 struct {
	Endpoint  string // e.g. https://s3.us-east-1.amazonaws.com or http://minio:9000
	Bucket    string
	Region    string
	PathStyle bool // true for MinIO / most on-prem stores
	Creds     func() (Credentials, error)
	Client    *http.Client
	Now       func() time.Time
}

func (s *S3) objectURL(key string) (string, error) {
	u, err := url.Parse(strings.TrimRight(s.Endpoint, "/"))
	if err != nil {
		return "", err
	}
	escKey := uriEncode(key, true)
	if s.PathStyle {
		u.RawPath = "/" + uriEncode(s.Bucket, false) + "/" + escKey
	} else {
		u.Host = s.Bucket + "." + u.Host
		u.RawPath = "/" + escKey
	}
	u.Path, _ = url.PathUnescape(u.RawPath)
	return u.String(), nil
}

// Put uploads body under key with a SHA-256 checksum, which S3 verifies and
// which also satisfies Object Lock's integrity-header requirement.
func (s *S3) Put(ctx context.Context, key string, body []byte, contentType string) error {
	target, err := s.objectURL(key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum[:]))
	creds, err := s.Creds()
	if err != nil {
		return err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	Sign(req, hex.EncodeToString(sum[:]), creds, s.Region, "s3", now())
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("s3 put %s: %s: %s", key, resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}
