package app

import (
	"strings"
	"testing"
)

func TestRewriteURL(t *testing.T) {
	r, err := RewriteDSN("postgresql://u:p%40ss@db.example.com:6543/app?schema=public&sslmode=require&connection_limit=5", "127.0.0.1:5433")
	if err != nil {
		t.Fatal(err)
	}
	if r.Upstream != "db.example.com:6543" || r.UpstreamSSL != "require" {
		t.Errorf("upstream %+v", r)
	}
	if !strings.HasPrefix(r.ClientDSN, "postgresql://u:p%40ss@127.0.0.1:5433/app?") || !strings.Contains(r.ClientDSN, "sslmode=disable") || !strings.Contains(r.ClientDSN, "schema=public") {
		t.Errorf("client %s", r.ClientDSN)
	}
	if strings.Contains(r.ExplainDSN, "schema=") || strings.Contains(r.ExplainDSN, "connection_limit") || !strings.Contains(r.ExplainDSN, "db.example.com:6543") || !strings.Contains(r.ExplainDSN, "sslmode=require") {
		t.Errorf("explain %s", r.ExplainDSN)
	}

	r, _ = RewriteDSN("postgres://localhost/app", "127.0.0.1:5433")
	if r.Upstream != "localhost:5432" || r.UpstreamSSL != "disable" {
		t.Errorf("defaults %+v", r)
	}
	r, _ = RewriteDSN("postgres://u@ep-x.neon.tech/app", "127.0.0.1:5433")
	if r.UpstreamSSL != "prefer" {
		t.Errorf("remote default should prefer TLS: %+v", r)
	}
	if _, err := RewriteDSN("postgres:///app?host=/var/run/postgresql", "127.0.0.1:5433"); err == nil {
		t.Error("unix socket should be refused")
	}
}

func TestRewriteKV(t *testing.T) {
	r, err := RewriteDSN("host=db port=6000 dbname=app user=u password='a b' sslmode=verify-full", "127.0.0.1:5433")
	if err != nil {
		t.Fatal(err)
	}
	if r.Upstream != "db:6000" || r.UpstreamSSL != "verify-full" {
		t.Errorf("%+v", r)
	}
	if r.ClientDSN != "dbname=app host=127.0.0.1 password='a b' port=5433 sslmode=disable user=u" {
		t.Errorf("client %q", r.ClientDSN)
	}
	if !strings.Contains(r.ExplainDSN, "host=db") || !strings.Contains(r.ExplainDSN, "sslmode=verify-full") {
		t.Errorf("explain %q", r.ExplainDSN)
	}
}
