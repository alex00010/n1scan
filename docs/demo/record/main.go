// Command record captures the n1scan live screen while the Prisma example
// runs its slow and fast versions, and writes the frames (ANSI text) as JSON.
// docs/demo/render.py turns them into docs/demo.gif.
//
//	go run ./docs/demo/record --dsn postgres://postgres:postgres@127.0.0.1:5432/blog > docs/demo/frames.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/alex00010/n1scan/internal/app"
	"github.com/alex00010/n1scan/internal/tui"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

type frame struct {
	At    float64 `json:"at"`
	Text  string  `json:"text"`
	Label string  `json:"label,omitempty"`
}

func main() {
	dsn := flag.String("dsn", "", "real database (with the demo schema)")
	example := flag.String("example", "examples/prisma-blog", "example app directory")
	width := flag.Int("width", 104, "columns")
	height := flag.Int("height", 30, "rows")
	flag.Parse()
	lipgloss.SetColorProfile(termenv.ANSI256)

	rw, err := app.RewriteDSN(*dsn, "127.0.0.1:5433")
	must(err)
	h := tui.NewHeadless("127.0.0.1:5433 → "+rw.Upstream, *width, *height)
	a, err := app.Start(app.Options{Listen: "127.0.0.1:5433", Upstream: rw.Upstream, UpstreamSSL: rw.UpstreamSSL, DSN: rw.ExplainDSN}, h.Sink())
	must(err)
	defer a.Stop()

	var frames []frame
	start := time.Now()
	snap := func(label string) {
		frames = append(frames, frame{At: time.Since(start).Seconds(), Text: h.Frame(), Label: label})
	}
	idle := func(d time.Duration, label string) {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			snap(label)
			time.Sleep(100 * time.Millisecond)
		}
	}
	runApp := func(script, label string) {
		cmd := exec.Command("node", "demo.ts", script)
		cmd.Dir = *example
		cmd.Env = append(os.Environ(), "DATABASE_URL="+rw.ClientDSN, "DEMO_PAUSE_MS=40")
		must(cmd.Start())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		for {
			select {
			case err := <-done:
				must(err)
				return
			case <-time.After(80 * time.Millisecond):
				snap(label)
			}
		}
	}

	abs, _ := filepath.Abs(*example)
	fmt.Fprintln(os.Stderr, "recording with", abs)
	idle(1500*time.Millisecond, "$ n1scan --dsn postgres://…/blog")
	runApp("slow", "app: 50 authors, then prisma.post.count() for each")
	idle(2500*time.Millisecond, "N+1 found, EXPLAIN suggests the missing index")
	runApp("fast", "fixed: include: { _count: { select: { posts: true } } }")
	idle(2500*time.Millisecond, "fixed version: one query, nothing reported")
	must(json.NewEncoder(os.Stdout).Encode(frames))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
