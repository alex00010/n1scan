package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
)

// n1scan mcp: a Model Context Protocol server over stdio (newline-delimited
// JSON-RPC 2.0) with two small tools, so a coding agent can measure a command
// and compare two measurements without parsing terminal output.

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

const mcpProtocol = "2025-06-18"

var mcpTools = []map[string]any{
	{
		"name": "n1scan_scan",
		"description": "Run a command (tests, a script hitting an endpoint) with its PostgreSQL connection string pointed at n1scan, and report N+1 queries, the parent query that caused each loop, and the number of queries. " +
			"Returns a summary and the path of a JSON report to pass to n1scan_diff. Measure before and after a change with the same command.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":         map[string]any{"type": "string", "description": "Shell command to run, e.g. \"npm test -- orders\" or \"pytest tests/test_orders.py\""},
				"cwd":             map[string]any{"type": "string", "description": "Working directory (default: the server's)"},
				"env":             map[string]any{"type": "string", "description": "Variable holding the connection string (default DATABASE_URL)"},
				"timeout_seconds": map[string]any{"type": "integer", "description": "Default 600"},
			},
			"required": []string{"command"},
		},
	},
	{
		"name":        "n1scan_diff",
		"description": "Compare two reports from n1scan_scan (before, after). Says which findings are new, fixed or unchanged and whether the comparison is verified: it is not when the second run captured no queries, the commands differ, or the command failed.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"before": map[string]any{"type": "string", "description": "Report path of the run before the change"},
				"after":  map[string]any{"type": "string", "description": "Report path of the run after the change"},
			},
			"required": []string{"before", "after"},
		},
	},
}

func mcpCmd(args []string) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(os.Stdout, "Usage: n1scan mcp\n\nServes the Model Context Protocol over stdio for coding agents, with the\ntools n1scan_scan and n1scan_diff. Add it to Claude Code with:\n  claude mcp add n1scan -- npx -y n1scan mcp\n")
		return 0
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan mcp:", err)
		return 1
	}
	if err := serveMCP(os.Stdin, os.Stdout, exe); err != nil {
		fmt.Fprintln(os.Stderr, "n1scan mcp:", err)
		return 1
	}
	return 0
}

func serveMCP(in io.Reader, out io.Writer, exe string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			enc.Encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue // notification (notifications/initialized, cancelled): no answer
		}
		resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
		switch req.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			json.Unmarshal(req.Params, &p)
			pv := p.ProtocolVersion
			if pv == "" {
				pv = mcpProtocol
			}
			resp.Result = map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "n1scan", "version": version},
				"instructions":    "Measure with n1scan_scan before changing code, fix the loop in the ORM, measure again with the same command, then call n1scan_diff. Only report a fix as verified when n1scan_diff says so.",
			}
		case "ping":
			resp.Result = map[string]any{}
		case "tools/list":
			resp.Result = map[string]any{"tools": mcpTools}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil {
				resp.Error = &rpcError{-32602, "invalid params"}
				break
			}
			text, isErr := callTool(p.Name, p.Arguments, exe)
			resp.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
		default:
			resp.Error = &rpcError{-32601, "method not found: " + req.Method}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func callTool(name string, raw json.RawMessage, exe string) (string, bool) {
	switch name {
	case "n1scan_scan":
		var a struct {
			Command string `json:"command"`
			Cwd     string `json:"cwd"`
			Env     string `json:"env"`
			Timeout int    `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Command) == "" {
			return "command is required", true
		}
		return toolScan(exe, a.Command, a.Cwd, a.Env, a.Timeout)
	case "n1scan_diff":
		var a struct {
			Before string `json:"before"`
			After  string `json:"after"`
		}
		if err := json.Unmarshal(raw, &a); err != nil || a.Before == "" || a.After == "" {
			return "before and after are required", true
		}
		return toolDiff(a.Before, a.After)
	}
	return "unknown tool " + name, true
}

// reports of this server process (calls are handled one at a time)
var (
	mcpDir string
	mcpSeq int
)

func toolScan(exe, command, cwd, envVar string, timeout int) (string, bool) {
	if timeout <= 0 {
		timeout = 600
	}
	if envVar == "" {
		envVar = "DATABASE_URL"
	}
	if mcpDir == "" {
		// one directory per server process for all its reports
		dir, err := os.MkdirTemp("", "n1scan-mcp-")
		if err != nil {
			return err.Error(), true
		}
		mcpDir = dir
	}
	mcpSeq++
	rep := filepath.Join(mcpDir, fmt.Sprintf("report-%d.json", mcpSeq))
	shell := []string{"sh", "-c", command}
	if runtime.GOOS == "windows" {
		shell = []string{"cmd", "/c", command}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	args := append([]string{"run", "--no-color", "--env", envVar, "--report", rep, "--"}, shell...)
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = cwd
	var outBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &outBuf
	runErr := cmd.Run()
	doc, err := report.ReadFile(rep)
	if err != nil {
		tail := outBuf.String()
		if len(tail) > 3000 {
			tail = tail[len(tail)-3000:]
		}
		return fmt.Sprintf("n1scan could not measure the command (%v). Output:\n%s", firstErr(runErr, err), tail), true
	}
	var b strings.Builder
	fmt.Fprintf(&b, "report: %s\nqueries: %d on %d connection(s)\n", rep, doc.Queries, doc.Connections)
	if doc.ExitCode != nil && *doc.ExitCode != 0 {
		fmt.Fprintf(&b, "the command exited with status %d\n", *doc.ExitCode)
	}
	if doc.Queries == 0 {
		fmt.Fprintf(&b, "NOTHING MEASURED: no query went through n1scan. The command must read the connection string from $%s (or pass env).\n", envVar)
		return b.String(), true
	}
	n := doc.Count(event.KindNPlusOne)
	fmt.Fprintf(&b, "n+1 findings: %d (other findings: %d)\n", n, len(doc.Findings)-n)
	for i, f := range doc.Findings {
		fmt.Fprintf(&b, "\n%d. %s, %d executions, largest burst %d, id %s\n   query: %s\n", i+1, f.Kind, f.Executions, f.MaxBurst, f.ID, report.Short(f.Example, 400))
		if f.Parent != "" {
			fmt.Fprintf(&b, "   parent: %s\n", report.Short(f.Parent, 400))
		}
		if f.Lineage != nil {
			fmt.Fprintf(&b, "   %s\n", report.LineageText(f.Lineage))
		}
		if w := report.Where(f.Route, f.Source); w != "" {
			fmt.Fprintf(&b, "   in %s\n", w)
		}
		if f.Fix != nil {
			fmt.Fprintf(&b, "   %s: %s\n", report.FixLabel(f.Fix), f.Fix.Fix)
		}
		if f.Suggestion != nil && f.Suggestion.DDL != "" {
			fmt.Fprintf(&b, "   index (proposal, do not apply without asking): %s\n", f.Suggestion.DDL)
		}
	}
	return b.String(), false
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func toolDiff(before, after string) (string, bool) {
	base, err := report.ReadFile(before)
	if err != nil {
		return err.Error(), true
	}
	head, err := report.ReadFile(after)
	if err != nil {
		return err.Error(), true
	}
	df := report.Compare(base, head, report.CompareOptions{AllowGrowth: 20})
	var b strings.Builder
	df.WriteText(&b)
	failing := df.Failing("new", []string{event.KindNPlusOne})
	switch {
	case len(df.Problems) > 0:
		b.WriteString("\nresult: NOT VERIFIED (see the reasons above)\n")
	case len(failing) > 0:
		fmt.Fprintf(&b, "\nresult: the change added %d N+1 finding(s)\n", len(failing))
	default:
		b.WriteString("\nresult: verified, no new N+1 findings\n")
	}
	return b.String(), len(df.Problems) > 0
}
