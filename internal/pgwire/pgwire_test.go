package pgwire

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Integration tests run against a real server when TENANTGATE_TEST_PG is set,
// e.g. postgres://tg:pw@127.0.0.1:5432/tenantgate?sslmode=require
func testPool(t *testing.T) *Pool {
	t.Helper()
	dsn := os.Getenv("TENANTGATE_TEST_PG")
	if dsn == "" {
		t.Skip("TENANTGATE_TEST_PG not set")
	}
	cfg, err := ParseURL(dsn)
	if err != nil {
		t.Fatal(err)
	}
	p := NewPool(cfg, nil, 4)
	t.Cleanup(p.Close)
	return p
}

func TestParseURL(t *testing.T) {
	c, err := ParseURL("postgres://u:p%40ss@db.internal:6432/ledger?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if c.User != "u" || c.Password != "p@ss" || c.Host != "db.internal" || c.Port != "6432" || c.Database != "ledger" || c.SSLMode != "require" {
		t.Fatalf("%+v", c)
	}
	d, _ := ParseURL("postgres://u@h/db")
	if d.SSLMode != "verify-full" || d.Port != "5432" {
		t.Fatalf("defaults must be secure: %+v", d)
	}
	if _, err := ParseURL("postgres://u@h/db?sslmode=prefer"); err == nil {
		t.Fatal("ambiguous sslmode must be rejected")
	}
}

func TestSCRAMRFC7677Vector(t *testing.T) {
	// RFC 7677 test vector (user "user", password "pencil").
	s := &scramState{password: "pencil", nonce: "rOprNGfwEbeRWgbNEkqO"}
	s.clientFirstBare = "n=user,r=rOprNGfwEbeRWgbNEkqO"
	final, err := s.clientFinal("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if final != want {
		t.Fatalf("client-final\n got %s\nwant %s", final, want)
	}
	if !s.verifyServer("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=") {
		t.Fatal("server signature should verify")
	}
	if s.verifyServer("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
		t.Fatal("forged server signature accepted")
	}
}

func TestQueryParamsNullsAndErrors(t *testing.T) {
	p := testPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Hostile input stays data: no injection is possible with bound parameters.
	evil := "x'); DROP TABLE pg_class; --"
	r, err := p.Query(ctx, "SELECT $1::text AS v, $2::text AS n, 41 + $3::int AS sum", &evil, nil, Str("1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.Columns, ",") != "v,n,sum" || *r.Rows[0][0] != evil || r.Rows[0][1] != nil || *r.Rows[0][2] != "42" {
		t.Fatalf("unexpected result %+v", r)
	}

	_, err = p.Query(ctx, "SELECT * FROM no_such_table")
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != "42P01" {
		t.Fatalf("want undefined_table error, got %v", err)
	}
	// The connection must still be usable after a server error.
	if r, err := p.Query(ctx, "SELECT 1"); err != nil || *r.Rows[0][0] != "1" {
		t.Fatalf("connection not reusable after error: %v", err)
	}
}

func TestExecAndConcurrency(t *testing.T) {
	p := testPool(t)
	ctx := context.Background()
	if err := p.Exec(ctx, `CREATE TEMP TABLE IF NOT EXISTS t (n int); SELECT 1;`); err != nil {
		t.Fatal(err)
	}
	if err := p.Exec(ctx, `CREATE TABLE IF NOT EXISTS pgwire_test_counter (id int PRIMARY KEY, n bigint NOT NULL);
		INSERT INTO pgwire_test_counter VALUES (1, 0) ON CONFLICT (id) DO UPDATE SET n = 0;`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Query(ctx, "UPDATE pgwire_test_counter SET n = n + $1 WHERE id = 1", Str("2")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	r, err := p.Query(ctx, "SELECT n FROM pgwire_test_counter WHERE id = 1")
	if err != nil || *r.Rows[0][0] != "100" {
		t.Fatalf("concurrent updates lost: %v %v", r, err)
	}
	_ = p.Exec(ctx, "DROP TABLE pgwire_test_counter")
}

func TestWrongPasswordRejected(t *testing.T) {
	dsn := os.Getenv("TENANTGATE_TEST_PG")
	if dsn == "" {
		t.Skip("TENANTGATE_TEST_PG not set")
	}
	cfg, _ := ParseURL(dsn)
	cfg.Password = "wrong"
	_, err := Connect(context.Background(), cfg, nil)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != "28P01" {
		t.Fatalf("want invalid_password, got %v", err)
	}
}

func TestVerifyFullRejectsUntrustedCert(t *testing.T) {
	dsn := os.Getenv("TENANTGATE_TEST_PG")
	if dsn == "" || !strings.Contains(dsn, "sslmode=require") {
		t.Skip("needs a TLS server with a self-signed certificate")
	}
	cfg, _ := ParseURL(dsn)
	cfg.SSLMode = "verify-full"
	if _, err := Connect(context.Background(), cfg, nil); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("verify-full must reject a self-signed certificate, got %v", err)
	}
}

func TestVerifyFullWithRootCert(t *testing.T) {
	ca := os.Getenv("TENANTGATE_TEST_PG_CA") // CA that signed the test server's certificate
	dsn := os.Getenv("TENANTGATE_TEST_PG")
	if ca == "" || dsn == "" {
		t.Skip("TENANTGATE_TEST_PG_CA not set")
	}
	cfg, _ := ParseURL(dsn)
	cfg.SSLMode, cfg.RootCertFile = "verify-full", ca
	c, err := Connect(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("verify-full with the right CA must succeed: %v", err)
	}
	c.Close()
}
