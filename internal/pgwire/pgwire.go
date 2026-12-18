// Package pgwire is a small PostgreSQL client built only on the Go standard
// library. It speaks protocol v3 with TLS, SCRAM-SHA-256 authentication (with
// server-signature verification) and the extended query protocol, so every
// value is sent as a bound parameter and never spliced into SQL.
//
// It deliberately supports only what tenantgate needs: parameterized
// statements with text-format results, simple multi-statement scripts for
// migrations, and a bounded connection pool. Keeping it in-tree preserves the
// project's zero-dependency property for air-gapped supply-chain review.
package pgwire

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config describes how to reach the server.
type Config struct {
	Host, Port         string
	User, Password     string
	Database           string
	SSLMode            string // disable | require | verify-full
	ConnectTimeout     time.Duration
	ApplicationName    string
	InsecureServerName string // overrides TLS ServerName (verify-full only)
	RootCertFile       string // PEM CA bundle for verify-full (e.g. the AWS RDS CA bundle)
}

// ParseURL parses postgres://user:pass@host:port/db?sslmode=require.
func ParseURL(dsn string) (Config, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return Config{}, fmt.Errorf("pgwire: bad url: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return Config{}, fmt.Errorf("pgwire: unsupported scheme %q", u.Scheme)
	}
	c := Config{Host: u.Hostname(), Port: u.Port(), Database: strings.TrimPrefix(u.Path, "/"),
		SSLMode: u.Query().Get("sslmode"), RootCertFile: u.Query().Get("sslrootcert"),
		ApplicationName: "tenantgate", ConnectTimeout: 5 * time.Second}
	if u.User != nil {
		c.User = u.User.Username()
		c.Password, _ = u.User.Password()
	}
	if c.Port == "" {
		c.Port = "5432"
	}
	if c.SSLMode == "" {
		c.SSLMode = "verify-full"
	}
	switch c.SSLMode {
	case "disable", "require", "verify-full":
	default:
		return Config{}, fmt.Errorf("pgwire: unsupported sslmode %q", c.SSLMode)
	}
	if c.User == "" || c.Host == "" {
		return Config{}, errors.New("pgwire: url needs a user and host")
	}
	if c.Database == "" {
		c.Database = c.User
	}
	return c, nil
}

// Error is a server-reported error (ErrorResponse).
type Error struct {
	Severity, Code, Message, Detail string
}

func (e *Error) Error() string {
	s := fmt.Sprintf("postgres %s %s: %s", e.Severity, e.Code, e.Message)
	if e.Detail != "" {
		s += " (" + e.Detail + ")"
	}
	return s
}

// Result holds the rows of one statement. NULL values are nil.
type Result struct {
	Columns []string
	Rows    [][]*string
	Tag     string
}

// Conn is a single connection. It is not safe for concurrent use; use Pool.
type Conn struct {
	nc     net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	broken bool
}

// Dialer lets callers route connections (e.g. through the egress guard).
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Connect opens and authenticates a connection.
func Connect(ctx context.Context, cfg Config, dial Dialer) (*Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	if cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
		defer cancel()
	}
	nc, err := dial(ctx, "tcp", net.JoinHostPort(cfg.Host, cfg.Port))
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	c := &Conn{nc: nc}
	if err := c.startup(cfg); err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = c.nc.SetDeadline(time.Time{})
	return c, nil
}

func (c *Conn) startup(cfg Config) error {
	if cfg.SSLMode != "disable" {
		// SSLRequest: length 8, code 80877103.
		req := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
		if _, err := c.nc.Write(req); err != nil {
			return err
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(c.nc, b); err != nil {
			return err
		}
		if b[0] != 'S' {
			return errors.New("pgwire: server refused TLS but sslmode requires it")
		}
		tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host}
		if cfg.InsecureServerName != "" {
			tc.ServerName = cfg.InsecureServerName
		}
		if cfg.RootCertFile != "" {
			pem, err := os.ReadFile(filepath.Clean(cfg.RootCertFile)) // #nosec G304 -- operator-supplied CA path
			if err != nil {
				return fmt.Errorf("pgwire: sslrootcert: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return errors.New("pgwire: sslrootcert contains no certificates")
			}
			tc.RootCAs = pool
		}
		if cfg.SSLMode == "require" {
			// libpq semantics: encrypt, but do not verify the certificate.
			tc.InsecureSkipVerify = true // #nosec G402 -- explicit sslmode=require; use verify-full to verify
		}
		tlsConn := tls.Client(c.nc, tc)
		if err := tlsConn.Handshake(); err != nil {
			return fmt.Errorf("pgwire: tls: %w", err)
		}
		c.nc = tlsConn
	}
	c.r = bufio.NewReaderSize(c.nc, 32<<10)
	c.w = bufio.NewWriterSize(c.nc, 16<<10)

	var body []byte
	body = binary.BigEndian.AppendUint32(body, 196608) // protocol 3.0
	for _, kv := range [][2]string{{"user", cfg.User}, {"database", cfg.Database}, {"application_name", cfg.ApplicationName}, {"client_encoding", "UTF8"}} {
		if kv[1] != "" {
			body = append(append(append(append(body, kv[0]...), 0), kv[1]...), 0)
		}
	}
	body = append(body, 0)
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)) // #nosec G115 -- startup packet is tiny
	if _, err := c.w.Write(append(msg, body...)); err != nil {
		return err
	}
	if err := c.w.Flush(); err != nil {
		return err
	}
	return c.authenticate(cfg)
}

func (c *Conn) send(typ byte, payload []byte) error {
	if err := c.w.WriteByte(typ); err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)+4)) // #nosec G115 -- bounded by caller
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.w.Write(payload)
	return err
}

const maxMessage = 64 << 20

func (c *Conn) recv() (byte, []byte, error) {
	typ, err := c.r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 4 || n > maxMessage {
		return 0, nil, fmt.Errorf("pgwire: bad message length %d", n)
	}
	buf := make([]byte, n-4)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return 0, nil, err
	}
	return typ, buf, nil
}

func parseError(b []byte) *Error {
	e := &Error{}
	for len(b) > 1 {
		code := b[0]
		end := 1
		for end < len(b) && b[end] != 0 {
			end++
		}
		val := string(b[1:end])
		switch code {
		case 'S':
			e.Severity = val
		case 'C':
			e.Code = val
		case 'M':
			e.Message = val
		case 'D':
			e.Detail = val
		}
		if end+1 > len(b) {
			break
		}
		b = b[end+1:]
	}
	return e
}

func (c *Conn) authenticate(cfg Config) error {
	var scram *scramState
	for {
		typ, b, err := c.recv()
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			return parseError(b)
		case 'R':
			if len(b) < 4 {
				return errors.New("pgwire: short auth message")
			}
			code := binary.BigEndian.Uint32(b)
			switch code {
			case 0: // AuthenticationOk
			case 3: // cleartext: only acceptable over TLS
				if cfg.SSLMode == "disable" {
					return errors.New("pgwire: refusing cleartext password without TLS")
				}
				if err := c.send('p', append([]byte(cfg.Password), 0)); err != nil {
					return err
				}
				if err := c.w.Flush(); err != nil {
					return err
				}
			case 10: // SASL: pick SCRAM-SHA-256
				if !strings.Contains(string(b[4:]), "SCRAM-SHA-256\x00") {
					return errors.New("pgwire: server offers no supported SASL mechanism")
				}
				scram = newScram(cfg.Password)
				first := scram.clientFirst()
				var p []byte
				p = append(append(p, "SCRAM-SHA-256"...), 0)
				p = binary.BigEndian.AppendUint32(p, uint32(len(first))) // #nosec G115 -- short
				p = append(p, first...)
				if err := c.send('p', p); err != nil {
					return err
				}
				if err := c.w.Flush(); err != nil {
					return err
				}
			case 11: // SASLContinue
				if scram == nil {
					return errors.New("pgwire: unexpected SASLContinue")
				}
				final, err := scram.clientFinal(string(b[4:]))
				if err != nil {
					return err
				}
				if err := c.send('p', []byte(final)); err != nil {
					return err
				}
				if err := c.w.Flush(); err != nil {
					return err
				}
			case 12: // SASLFinal: verify the server knew the password too
				if scram == nil || !scram.verifyServer(string(b[4:])) {
					return errors.New("pgwire: SCRAM server signature mismatch (possible MITM)")
				}
			case 5:
				return errors.New("pgwire: md5 auth is not supported; use scram-sha-256")
			default:
				return fmt.Errorf("pgwire: unsupported auth method %d", code)
			}
		case 'Z':
			return nil // ready for query
		case 'S', 'K', 'N':
			// ParameterStatus, BackendKeyData, Notice: ignored
		default:
			return fmt.Errorf("pgwire: unexpected message %q during startup", typ)
		}
	}
}

type scramState struct {
	password, nonce, clientFirstBare, authMessage string
	saltedPassword                                []byte
}

func newScram(password string) *scramState {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return &scramState{password: password, nonce: base64.RawStdEncoding.EncodeToString(b)}
}

func (s *scramState) clientFirst() string {
	s.clientFirstBare = "n=,r=" + s.nonce // user comes from the startup packet
	return "n,," + s.clientFirstBare
}

func hmacSum(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (s *scramState) clientFinal(serverFirst string) (string, error) {
	var nonce, salt string
	iter := 0
	for _, part := range strings.Split(serverFirst, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "r":
			nonce = v
		case "s":
			salt = v
		case "i":
			iter, _ = strconv.Atoi(v)
		}
	}
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return "", errors.New("pgwire: SCRAM nonce mismatch")
	}
	if iter < 4096 {
		return "", errors.New("pgwire: SCRAM iteration count too low")
	}
	saltBytes, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return "", fmt.Errorf("pgwire: SCRAM salt: %w", err)
	}
	s.saltedPassword, err = pbkdf2.Key(sha256.New, s.password, saltBytes, iter, 32)
	if err != nil {
		return "", err
	}
	withoutProof := "c=biws,r=" + nonce
	s.authMessage = s.clientFirstBare + "," + serverFirst + "," + withoutProof
	clientKey := hmacSum(s.saltedPassword, "Client Key")
	stored := sha256.Sum256(clientKey)
	sig := hmacSum(stored[:], s.authMessage)
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (s *scramState) verifyServer(serverFinal string) bool {
	v, ok := strings.CutPrefix(serverFinal, "v=")
	if !ok {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return false
	}
	want := hmacSum(hmacSum(s.saltedPassword, "Server Key"), s.authMessage)
	return hmac.Equal(got, want)
}

// Query runs one parameterized statement ($1, $2, …) using the extended
// protocol. args are sent in text format; nil means SQL NULL.
func (c *Conn) Query(ctx context.Context, sql string, args ...*string) (*Result, error) {
	if c.broken {
		return nil, errors.New("pgwire: connection is broken")
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.nc.SetDeadline(dl)
		defer func() { _ = c.nc.SetDeadline(time.Time{}) }()
	}
	var p []byte
	p = append(append(append(p, 0), sql...), 0) // unnamed statement
	p = binary.BigEndian.AppendUint16(p, 0)
	if err := c.send('P', p); err != nil {
		return nil, c.fail(err)
	}
	b := []byte{0, 0} // unnamed portal, unnamed statement
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(args))) // #nosec G115 -- callers pass few args
	for _, a := range args {
		if a == nil {
			b = binary.BigEndian.AppendUint32(b, 0xFFFFFFFF)
			continue
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(*a))) // #nosec G115 -- bounded by maxMessage
		b = append(b, *a...)
	}
	b = binary.BigEndian.AppendUint16(b, 0)
	for _, m := range []struct {
		t byte
		p []byte
	}{{'B', b}, {'D', []byte{'P', 0}}, {'E', []byte{0, 0, 0, 0, 0}}, {'S', nil}} {
		if err := c.send(m.t, m.p); err != nil {
			return nil, c.fail(err)
		}
	}
	if err := c.w.Flush(); err != nil {
		return nil, c.fail(err)
	}
	return c.readResults()
}

// Exec runs a script of one or more statements without parameters (simple
// query protocol). Use only for static SQL such as migrations.
func (c *Conn) Exec(ctx context.Context, script string) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.nc.SetDeadline(dl)
		defer func() { _ = c.nc.SetDeadline(time.Time{}) }()
	}
	if err := c.send('Q', append([]byte(script), 0)); err != nil {
		return c.fail(err)
	}
	if err := c.w.Flush(); err != nil {
		return c.fail(err)
	}
	_, err := c.readResults()
	return err
}

func (c *Conn) readResults() (*Result, error) {
	res := &Result{}
	var qerr error
	for {
		typ, b, err := c.recv()
		if err != nil {
			return nil, c.fail(err)
		}
		switch typ {
		case 'T':
			res.Columns = parseRowDescription(b)
		case 'D':
			row, err := parseDataRow(b)
			if err != nil {
				return nil, c.fail(err)
			}
			res.Rows = append(res.Rows, row)
		case 'C':
			res.Tag = strings.TrimRight(string(b), "\x00")
		case 'E':
			qerr = parseError(b) // the server skips to Sync; keep reading until 'Z'
		case 'Z':
			return res, qerr
		case '1', '2', 'n', 'I', 's', 'N', 'S':
		default:
			return nil, c.fail(fmt.Errorf("pgwire: unexpected message %q", typ))
		}
	}
}

func parseRowDescription(b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	cols := make([]string, 0, n)
	for i := 0; i < n; i++ {
		end := 0
		for end < len(b) && b[end] != 0 {
			end++
		}
		cols = append(cols, string(b[:end]))
		if end+19 > len(b) {
			break
		}
		b = b[end+19:] // NUL + 18 bytes of type metadata
	}
	return cols
}

func parseDataRow(b []byte) ([]*string, error) {
	if len(b) < 2 {
		return nil, errors.New("pgwire: short DataRow")
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	row := make([]*string, n)
	for i := 0; i < n; i++ {
		if len(b) < 4 {
			return nil, errors.New("pgwire: truncated DataRow")
		}
		l := int32(binary.BigEndian.Uint32(b)) // #nosec G115 -- protocol defines a signed length
		b = b[4:]
		if l < 0 {
			continue
		}
		if int(l) > len(b) {
			return nil, errors.New("pgwire: truncated DataRow value")
		}
		s := string(b[:l])
		row[i] = &s
		b = b[l:]
	}
	return row, nil
}

func (c *Conn) fail(err error) error {
	c.broken = true
	return err
}

// Close sends Terminate and closes the socket.
func (c *Conn) Close() error {
	_ = c.send('X', nil)
	_ = c.w.Flush()
	return c.nc.Close()
}

// Str is a helper for building parameter lists.
func Str(s string) *string { return &s }
