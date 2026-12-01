package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
)

func write(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), ".n1scan.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRejectsTyposAndEmptyBudgets(t *testing.T) {
	for body, want := range map[string]string{
		"budgets:\n  - max_queris: 10\n":                       "max_queris",
		"budgets:\n  - name: x\n":                              "sets no limit",
		"mode: maybe\n":                                        "mode",
		"budgets:\n  - route: /a\n    max_unique_queries: 3\n": "whole run only",
		"budgets:\n  - max_n1: -1\n":                           "negative",
	} {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err %v, want %q", body, err, want)
		}
	}
	c, err := Load(write(t, ""))
	if err != nil || c.Mode != "fail" || len(c.Budgets) != 0 {
		t.Fatalf("empty file: %+v %v", c, err)
	}
}

func TestEvaluate(t *testing.T) {
	c, err := Load(write(t, `
budgets:
  - max_queries: 100
    max_n1: 0
  - route: GET /orders
    max_queries: 10
    max_burst: 3
`))
	if err != nil {
		t.Fatal(err)
	}
	d := &report.Document{
		Queries:       60,
		UniqueQueries: 4,
		Routes:        []report.RouteCount{{Route: "GET /orders", Queries: 21}},
		Findings:      []report.Finding{{Kind: event.KindNPlusOne, Route: "GET /orders", MaxBurst: 20}},
	}
	got := c.Evaluate(d)
	bad := 0
	for _, r := range got {
		if !r.OK {
			bad++
		}
	}
	// whole run: queries ok, n1 1 > 0; route: queries 21 > 10, burst 20 > 3
	if len(got) != 4 || bad != 3 || got[0].OK {
		t.Fatalf("%+v", got)
	}
}

func TestMaxSlow(t *testing.T) {
	c, err := Load(write(t, "budgets:\n  - max_slow: 0\n  - route: GET /orders\n    max_slow: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := &report.Document{
		Queries: 10,
		Findings: []report.Finding{
			{Kind: event.KindSlow, Route: "GET /orders"},
			{Kind: event.KindSlow, Route: "GET /users"},
			{Kind: event.KindNPlusOne, Route: "GET /orders"},
		},
	}
	got := c.Evaluate(d)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, r := range got {
		switch {
		case r.Budget == "whole run" && (r.Actual != 2 || r.OK):
			t.Errorf("whole run: %+v", r)
		case r.Budget == "GET /orders" && (r.Actual != 1 || !r.OK):
			t.Errorf("route: %+v", r)
		}
	}
}
