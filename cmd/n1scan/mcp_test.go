package main

import (
	"bufio"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
)

func TestMCPSession(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, fs ...event.Finding) string {
		s := report.NewSummary()
		for i := 0; i < 21; i++ {
			s.AddQuery("select * from posts where author_id = ?", "")
		}
		for _, f := range fs {
			s.AddFinding(f)
		}
		p := filepath.Join(dir, name)
		if err := report.Build(s, "test", "npm test", true).WriteFile(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	n1 := event.Finding{Kind: event.KindNPlusOne, Fingerprint: "select * from posts where author_id = ?", FirstSQL: "SELECT * FROM posts WHERE author_id = $1", Count: 20, Distinct: 20, Total: time.Millisecond, Final: true}
	before := mk("before.json", n1)
	after := mk("after.json")

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"n1scan_diff","arguments":{"before":` + q(before) + `,"after":` + q(after) + `}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"n1scan_diff","arguments":{"before":` + q(after) + `,"after":` + q(before) + `}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"nope"}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"n1scan_scan","arguments":{}}}`,
	}, "\n") + "\n"
	var out strings.Builder
	if err := serveMCP(strings.NewReader(in), &out, "n1scan"); err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad json %q", sc.Text())
		}
		resps = append(resps, m)
	}
	if len(resps) != 6 {
		t.Fatalf("want 6 responses (the notification gets none), got %d:\n%s", len(resps), out.String())
	}
	init := resps[0]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" || init["serverInfo"].(map[string]any)["name"] != "n1scan" {
		t.Errorf("initialize: %v", init)
	}
	tools := resps[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Errorf("tools: %v", tools)
	}
	text := func(i int) (string, bool) {
		r := resps[i]["result"].(map[string]any)
		return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"].(bool)
	}
	if s, isErr := text(2); isErr || !strings.Contains(s, "1 fixed") || !strings.Contains(s, "verified, no new N+1") {
		t.Errorf("fixed diff: %v %s", isErr, s)
	}
	if s, _ := text(3); !strings.Contains(s, "added 1 N+1") {
		t.Errorf("regression diff: %s", s)
	}
	if resps[4]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", resps[4])
	}
	if s, isErr := text(5); !isErr || !strings.Contains(s, "command is required") {
		t.Errorf("scan without command: %v %s", isErr, s)
	}
}

func q(s string) string { b, _ := json.Marshal(s); return string(b) }
