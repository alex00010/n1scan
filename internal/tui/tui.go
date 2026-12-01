// Package tui is the live terminal screen.
package tui

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Sink feeds the TUI from proxy goroutines. Queries are batched so a busy
// app does not flood the renderer.
type Sink struct {
	mu      sync.Mutex
	prog    *tea.Program
	direct  func(tea.Msg) // headless mode
	pending []event.Query
}

// Conn implements app.Sink.
func (s *Sink) Conn(id int64, open bool, _ map[string]string) {
	s.send(connMsg{open: open})
}

// Query implements app.Sink.
func (s *Sink) Query(q event.Query) {
	s.mu.Lock()
	s.pending = append(s.pending, q)
	if len(s.pending) > 500 {
		s.pending = s.pending[len(s.pending)-500:]
	}
	s.mu.Unlock()
}

// Finding implements app.Sink.
func (s *Sink) Finding(f event.Finding) { s.send(findingMsg(f)) }

// Suggestion implements app.Sink.
func (s *Sink) Suggestion(fp string, sg *event.Suggestion) {
	s.send(suggestionMsg{fp: fp, s: sg})
}

func (s *Sink) send(m tea.Msg) {
	s.mu.Lock()
	p, d := s.prog, s.direct
	s.mu.Unlock()
	if d != nil {
		d(m)
	} else if p != nil {
		p.Send(m)
	}
}

func (s *Sink) drain() []event.Query {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.pending
	s.pending = nil
	return q
}

type (
	connMsg       struct{ open bool }
	findingMsg    event.Finding
	suggestionMsg struct {
		fp string
		s  *event.Suggestion
	}
	tickMsg time.Time
)

type row struct {
	kind       string
	fp         string
	example    string
	parent     string
	params     []string
	lastParams []string
	count      int // executions over all bursts
	bursts     int
	live       int // count of the open burst
	liveTotal  time.Duration
	liveSince  time.Time
	total      time.Duration
	last       time.Time
	sugg       *event.Suggestion
}

// Model is the bubbletea model.
type Model struct {
	sink     *Sink
	header   string
	width    int
	height   int
	conns    int
	queries  int
	recent   []event.Query
	rows     map[string]*row
	order    []string
	selected int
	paused   bool
	rate     float64
	lastN    int
	lastT    time.Time
	started  time.Time
}

// New returns the program and the sink to give to the app.
func New(header string) (*tea.Program, *Sink) {
	s := &Sink{}
	m := &Model{sink: s, header: header, rows: map[string]*row{}, lastT: time.Now(), started: time.Now()}
	p := tea.NewProgram(m, tea.WithAltScreen())
	s.mu.Lock()
	s.prog = p
	s.mu.Unlock()
	return p, s
}

func tick() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd { return tick() }

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "p", " ":
			m.paused = !m.paused
		case "c":
			m.rows = map[string]*row{}
			m.order = nil
			m.recent = nil
			m.selected = 0
		case "up", "k":
			if m.selected > 0 {
				m.selected--
			}
		case "down", "j":
			if m.selected < len(m.order)-1 {
				m.selected++
			}
		}
	case connMsg:
		if msg.open {
			m.conns++
		} else {
			m.conns--
		}
	case findingMsg:
		f := event.Finding(msg)
		if f.Withdrawn {
			// shown live, then classified as something that is not reported
			if r := m.rows[f.Fingerprint]; r != nil && r.count == 0 {
				delete(m.rows, f.Fingerprint)
				for i, fp := range m.order {
					if fp == f.Fingerprint {
						m.order = append(m.order[:i], m.order[i+1:]...)
						break
					}
				}
				if m.selected >= len(m.order) && m.selected > 0 {
					m.selected--
				}
			} else if r != nil {
				r.live, r.liveTotal = 0, 0
			}
			return m, nil
		}
		r := m.rows[f.Fingerprint]
		if r == nil {
			r = &row{fp: f.Fingerprint, example: f.FirstSQL, params: f.FirstParams, parent: f.ParentSQL}
			m.rows[f.Fingerprint] = r
			m.order = append(m.order, f.Fingerprint)
		}
		if f.Kind == event.KindSlow {
			// one event per slow execution; a shape that is also a loop
			// keeps its loop row
			if r.kind == "" || r.kind == event.KindSlow {
				r.kind = event.KindSlow
				r.count++
				r.total += f.Total
				r.last = time.Now()
				if f.Suggestion != nil {
					r.sugg = f.Suggestion
				}
				m.sortRows()
			}
			return m, nil
		}
		if r.kind == event.KindSlow {
			// slow executions were counted; the loop's own numbers replace them
			r.count, r.total, r.bursts = 0, 0, 0
			r.kind = ""
		}
		if r.kind == "" || (r.kind != event.KindNPlusOne && f.Kind != event.KindDuplicate) {
			r.kind = f.Kind
		}
		r.lastParams = f.LastParams
		r.last = time.Now()
		if f.Suggestion != nil {
			r.sugg = f.Suggestion
		}
		if f.Final {
			r.count += f.Count
			r.bursts++
			r.total += f.Total
			r.live = 0
			r.liveTotal = 0
		} else {
			r.live = f.Count
			r.liveTotal = f.Total
			r.liveSince = f.Last
		}
		m.sortRows()
	case suggestionMsg:
		if r := m.rows[msg.fp]; r != nil {
			r.sugg = msg.s
		}
	case tickMsg:
		qs := m.sink.drain()
		m.queries += len(qs)
		for _, q := range qs {
			if r := m.rows[q.Fingerprint]; r != nil && r.live > 0 && q.Start.After(r.liveSince) {
				r.live++
				r.liveTotal += q.Duration
				r.liveSince = q.Start
			}
		}
		if !m.paused {
			m.recent = append(m.recent, qs...)
			if len(m.recent) > 200 {
				m.recent = m.recent[len(m.recent)-200:]
			}
		}
		if d := time.Since(m.lastT); d >= time.Second {
			m.rate = float64(m.queries-m.lastN) / d.Seconds()
			m.lastN, m.lastT = m.queries, time.Now()
		}
		return m, tick()
	}
	return m, nil
}

func (m *Model) sortRows() {
	sel := ""
	if m.selected < len(m.order) {
		sel = m.order[m.selected]
	}
	sort.SliceStable(m.order, func(i, j int) bool {
		a, b := m.rows[m.order[i]], m.rows[m.order[j]]
		return a.count+a.live > b.count+b.live
	})
	for i, fp := range m.order {
		if fp == sel {
			m.selected = i
		}
	}
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("57")).Padding(0, 1)
	dim        = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	red        = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	yellow     = lipgloss.NewStyle().Foreground(lipgloss.Color("11")).Bold(true)
	green      = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	blue       = lipgloss.NewStyle().Foreground(lipgloss.Color("12")).Bold(true)
	selStyle   = lipgloss.NewStyle().Background(lipgloss.Color("236"))
	section    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
)

// View implements tea.Model.
func (m *Model) View() string {
	w := m.width
	if w <= 0 {
		w = 100
	}
	h := m.height
	if h <= 0 {
		h = 30
	}
	var b strings.Builder
	state := ""
	if m.paused {
		state = yellow.Render("  PAUSED")
	}
	b.WriteString(titleStyle.Render("n1scan") + " " + dim.Render(m.header) + state + "\n")
	nplus := 0
	for _, fp := range m.order {
		if m.rows[fp].kind == event.KindNPlusOne {
			nplus++
		}
	}
	stat := fmt.Sprintf("connections %d · queries %d · %.0f q/s · ", m.conns, m.queries, m.rate)
	if nplus > 0 {
		stat += red.Render(fmt.Sprintf("%d N+1 pattern(s)", nplus))
	} else {
		stat += green.Render("no N+1 yet")
	}
	b.WriteString(stat + "\n\n")

	// findings
	b.WriteString(section.Render("Findings") + dim.Render("  (↑/↓ select)") + "\n")
	maxFind := 6
	if len(m.order) == 0 {
		b.WriteString(dim.Render("  waiting for repeated queries… point your app at the proxy") + "\n")
	}
	for i, fp := range m.order {
		if i >= maxFind {
			b.WriteString(dim.Render(fmt.Sprintf("  … %d more", len(m.order)-maxFind)) + "\n")
			break
		}
		r := m.rows[fp]
		label := red.Render("N+1 ")
		switch r.kind {
		case event.KindDuplicate:
			label = yellow.Render("DUP ")
		case event.KindBatchable:
			label = yellow.Render("BATCH")
		case event.KindParallel:
			label = dim.Render("PAR ")
		case event.KindPagination:
			label = dim.Render("PAGE")
		case event.KindSlow:
			label = blue.Render("SLOW")
		}
		live := ""
		if r.live > 0 {
			live = red.Render(" ● live")
		}
		line := fmt.Sprintf(" %s ×%-5d %8s %s%s", label, r.count+r.live, report.Dur(r.total+r.liveTotal), report.Short(fp, max(20, w-44)), live)
		if i == m.selected {
			line = selStyle.Render(line)
		}
		b.WriteString(line + "\n")
	}
	used := 4 + min(len(m.order), maxFind+1) + 1
	if len(m.order) == 0 {
		used++
	}

	// detail of selected
	if m.selected < len(m.order) {
		r := m.rows[m.order[m.selected]]
		b.WriteString("\n" + section.Render("Selected") + "\n")
		b.WriteString("  " + report.Short(r.example, max(20, w-4)) + "\n")
		used += 3
		if r.parent != "" {
			b.WriteString(dim.Render("  after "+report.Short(r.parent, max(20, w-10))) + "\n")
			used++
		}
		if len(r.params) > 0 {
			b.WriteString(dim.Render(fmt.Sprintf("  params %s … %s", strings.Join(r.params, ", "), strings.Join(r.lastParams, ", "))) + "\n")
			used++
		}
		if r.sugg != nil {
			switch {
			case r.sugg.DDL != "":
				b.WriteString("  " + green.Render("index: "+r.sugg.DDL) + "\n")
				b.WriteString(dim.Render("  "+report.Short(r.sugg.Reason, max(20, w-4))) + "\n")
				used += 2
			case r.sugg.PlanError != "":
				b.WriteString(dim.Render("  explain: "+report.Short(r.sugg.PlanError, max(20, w-13))) + "\n")
				used++
			case r.sugg.Reason != "":
				b.WriteString(dim.Render("  "+report.Short(r.sugg.Reason, max(20, w-4))) + "\n")
				used++
			}
		}
	}

	// recent queries
	b.WriteString("\n" + section.Render("Recent queries") + "\n")
	used += 3
	space := h - used - 1
	if space < 3 {
		space = 3
	}
	start := len(m.recent) - space
	if start < 0 {
		start = 0
	}
	var maxDur time.Duration
	for _, q := range m.recent[start:] {
		if q.Duration > maxDur {
			maxDur = q.Duration
		}
	}
	for _, q := range m.recent[start:] {
		bar := latencyBar(q.Duration, maxDur, 10)
		dur := fmt.Sprintf("%8s", report.Dur(q.Duration))
		st := dim
		switch {
		case q.Err != "":
			st = red
		case q.Duration > 100*time.Millisecond:
			st = yellow
		}
		text := report.Short(q.SQL, max(20, w-30))
		if m.rows[q.Fingerprint] != nil && m.rows[q.Fingerprint].kind == event.KindNPlusOne {
			text = red.Render(text)
		}
		b.WriteString(fmt.Sprintf(" %s %s c%-3d %s\n", st.Render(dur), bar, q.ConnID, text))
	}
	b.WriteString(dim.Render(" q quit · p pause · c clear"))
	return b.String()
}

func latencyBar(d, maxDur time.Duration, width int) string {
	if maxDur <= 0 {
		return strings.Repeat(" ", width)
	}
	n := int(float64(width) * float64(d) / float64(maxDur))
	if n < 1 {
		n = 1
	}
	if n > width {
		n = width
	}
	c := "10"
	switch {
	case d > 100*time.Millisecond:
		c = "9"
	case d > 10*time.Millisecond:
		c = "11"
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color(c)).Render(strings.Repeat("█", n)) + strings.Repeat(" ", width-n)
}

// Headless drives the model without a terminal, for recordings and tests.
type Headless struct {
	mu   sync.Mutex
	m    *Model
	sink *Sink
}

// NewHeadless returns a model of the given size fed by its own sink.
func NewHeadless(header string, width, height int) *Headless {
	h := &Headless{}
	h.sink = &Sink{direct: h.update}
	h.m = &Model{sink: h.sink, header: header, rows: map[string]*row{}, lastT: time.Now(), started: time.Now(), width: width, height: height}
	return h
}

func (h *Headless) update(msg tea.Msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m.Update(msg)
}

// Sink returns the app.Sink that feeds this model.
func (h *Headless) Sink() *Sink { return h.sink }

// Frame advances the clock one tick and renders the screen.
func (h *Headless) Frame() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m.Update(tickMsg(time.Now()))
	return h.m.View()
}
