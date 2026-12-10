// Package explain asks PostgreSQL for the plan of a repeated query (EXPLAIN,
// never ANALYZE, inside a READ ONLY transaction with a statement timeout) and
// turns a sequential scan with a filter into a CREATE INDEX suggestion.
package explain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Config of the explainer.
type Config struct {
	DSN       string
	Timeout   time.Duration // statement_timeout for EXPLAIN, default 2s
	MinRows   float64       // only suggest for tables with at least this many rows, default 1000
	DialTries int
	// PrepareOnly explains parameterised queries with PREPARE + a forced
	// generic plan even on PostgreSQL 16+ (the PostgreSQL 12-15 path; tests).
	PrepareOnly bool
}

// Explainer is safe for concurrent use; calls are serialised on one connection.
type Explainer struct {
	cfg     Config
	mu      sync.Mutex
	conn    *pgx.Conn
	connDB  string // database conn is in
	version int
	crdb    bool // CockroachDB: its own EXPLAIN and index recommendations
	cache   map[string]*event.Suggestion
}

// New returns an explainer. It connects lazily.
func New(cfg Config) *Explainer {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.MinRows <= 0 {
		cfg.MinRows = 1000
	}
	return &Explainer{cfg: cfg, cache: map[string]*event.Suggestion{}}
}

// Close closes the connection.
func (e *Explainer) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.conn != nil {
		e.conn.Close(context.Background())
		e.conn = nil
	}
}

// connect opens (or reuses) the connection, in database db when it is not
// empty: the application's statements name tables of the database it
// connected to, which need not be the one in the DSN.
func (e *Explainer) connect(ctx context.Context, db string) error {
	cfg, err := pgx.ParseConfig(e.cfg.DSN)
	if err != nil {
		return err
	}
	if db != "" {
		cfg.Database = db
	}
	if e.conn != nil && !e.conn.IsClosed() {
		if e.connDB == cfg.Database {
			return nil
		}
		e.conn.Close(ctx)
		e.conn = nil
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	cfg.RuntimeParams["application_name"] = "n1scan-explain"
	cfg.RuntimeParams["default_transaction_read_only"] = "on"
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	var v int
	if err := c.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&v); err != nil {
		c.Close(ctx)
		return err
	}
	var full string
	if err := c.QueryRow(ctx, "SELECT version()").Scan(&full); err != nil {
		c.Close(ctx)
		return err
	}
	e.conn, e.connDB, e.version, e.crdb = c, cfg.Database, v, strings.Contains(full, "CockroachDB")
	return nil
}

// SkipError is returned when the server rejected the statement itself (an
// unknown table or column in the explain connection's database, a type it
// cannot infer): there is simply no suggestion, not a problem to show.
type SkipError struct {
	Code, Message string
}

func (s *SkipError) Error() string { return s.Message + " (SQLSTATE " + s.Code + ")" }

// skippable reports whether a server error means the statement cannot be
// planned here: syntax and undefined objects (class 42), unknown schema or
// database, unsupported features.
func skippable(err error) (*SkipError, bool) {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return nil, false
	}
	if strings.HasPrefix(pe.Code, "42") || pe.Code == "3F000" || pe.Code == "3D000" || pe.Code == "0A000" {
		return &SkipError{Code: pe.Code, Message: pe.Message}, true
	}
	return nil, false
}

// IdentifiersOnly reports whether a skip's message echoes only identifiers
// (table, column, function, schema names), never values.
func (s *SkipError) IdentifiersOnly() bool {
	switch s.Code {
	case "42P01", "42703", "42883", "42704", "3F000", "3D000":
		return true
	}
	return false
}

var placeholder = regexp.MustCompile(`\$\d+`)

// Explainable reports whether n1scan will try to EXPLAIN this statement.
// Normalised text (a fingerprint or redacted SQL, with ? where values were)
// is never explainable: only the statement as the application sent it is.
func Explainable(sql string) bool {
	parts := fingerprint.Split(sql)
	if len(parts) != 1 || hasValuePlaceholder(parts[0]) {
		return false
	}
	fp := fingerprint.Fingerprint(parts[0])
	if !(strings.HasPrefix(fp, "select ") || strings.HasPrefix(fp, "with ")) {
		return false
	}
	for _, w := range []string{" insert ", " update ", " delete ", " merge ", " into ", " for update", " for share", " for no key update", " for key share"} {
		if strings.Contains(" "+strings.NewReplacer("(", " ", ")", " ", ",", " ").Replace(fp)+" ", w) {
			return false
		}
	}
	return true
}

// Suggest returns an index suggestion for sql, or nil when the plan looks
// fine. Results are cached per fingerprint.
func (e *Explainer) Suggest(ctx context.Context, sql string) (*event.Suggestion, error) {
	return e.SuggestIn(ctx, "", sql)
}

// SuggestIn is Suggest for a statement that ran in database db (empty: the
// DSN's database). A *SkipError means the server could not plan the
// statement there; it is cached like a "no suggestion".
func (e *Explainer) SuggestIn(ctx context.Context, db, sql string) (*event.Suggestion, error) {
	if !Explainable(sql) {
		return nil, nil
	}
	key := db + "\x00" + fingerprint.Fingerprint(sql)
	e.mu.Lock()
	defer e.mu.Unlock()
	if s, ok := e.cache[key]; ok {
		return s, nil
	}
	s, err := e.suggest(ctx, db, sql)
	if err != nil {
		if e.conn != nil && e.conn.IsClosed() {
			e.conn = nil
		}
		if skip, ok := skippable(err); ok {
			e.cache[key] = nil
			return nil, skip
		}
		return nil, err
	}
	e.cache[key] = s
	return s, nil
}

func (e *Explainer) suggest(ctx context.Context, db, sql string) (*event.Suggestion, error) {
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Timeout+5*time.Second)
	defer cancel()
	if err := e.connect(ctx, db); err != nil {
		return nil, fmt.Errorf("explain connection: %w", err)
	}
	if e.crdb {
		return e.suggestCRDB(ctx, sql)
	}
	opts := "FORMAT JSON, VERBOSE"
	prepare := false
	if placeholder.MatchString(sql) {
		switch {
		case e.version >= 160000 && !e.cfg.PrepareOnly:
			opts += ", GENERIC_PLAN"
		case e.version >= 120000:
			// PostgreSQL 12-15: PREPARE the statement and EXPLAIN EXECUTE it
			// with plan_cache_mode forcing the generic plan, so the NULL
			// arguments do not shape the plan
			prepare = true
		default:
			return nil, errors.New("explaining parameterised queries needs PostgreSQL 12+")
		}
	}
	tx, err := e.conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", e.cfg.Timeout.Milliseconds())); err != nil {
		return nil, err
	}
	// Simple protocol so $n placeholders reach the server untouched. The text
	// is a single statement (checked by Explainable) and runs read-only.
	stmt := "EXPLAIN (" + opts + ") " + sql
	if prepare {
		if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode = force_generic_plan"); err != nil {
			return nil, err
		}
		if _, err := tx.Conn().PgConn().Exec(ctx, "PREPARE n1scan_explain AS "+sql).ReadAll(); err != nil {
			return nil, fmt.Errorf("PREPARE for EXPLAIN: %w", err)
		}
		// prepared statements outlive the transaction: drop it after the
		// rollback (DEALLOCATE fails inside an aborted transaction)
		defer func() {
			tx.Rollback(context.Background())
			e.conn.PgConn().Exec(context.Background(), "DEALLOCATE n1scan_explain").ReadAll()
		}()
		var n int
		if err := tx.QueryRow(ctx, "SELECT cardinality(parameter_types) FROM pg_prepared_statements WHERE name = 'n1scan_explain'").Scan(&n); err != nil {
			return nil, err
		}
		args := make([]string, n)
		for i := range args {
			args[i] = "NULL"
		}
		stmt = "EXPLAIN (" + opts + ") EXECUTE n1scan_explain"
		if n > 0 {
			stmt += "(" + strings.Join(args, ", ") + ")"
		}
	}
	res, err := tx.Conn().PgConn().Exec(ctx, stmt).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(res) != 1 || len(res[0].Rows) != 1 || len(res[0].Rows[0]) != 1 {
		return nil, errors.New("unexpected EXPLAIN output")
	}
	scans, err := SeqScans(res[0].Rows[0][0])
	if err != nil {
		return nil, err
	}
	var best *event.Suggestion
	for _, sc := range scans {
		cols, ok := FilterColumns(sc.Filter)
		expr := ""
		if ok && len(cols) == 0 {
			if ex := FilterExpressions(sc.Filter); len(ex) > 0 {
				expr = ex[0]
			}
		}
		if !ok || (len(cols) == 0 && expr == "") {
			continue
		}
		var rows float64
		var hasIndex bool
		rel := pgx.Identifier{sc.Schema, sc.Relation}.Sanitize()
		if expr != "" {
			err = tx.QueryRow(ctx, `SELECT c.reltuples::float8,
				EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indexprs IS NOT NULL
				        AND pg_get_indexdef(i.indexrelid) ILIKE '%' || $2 || '%')
				FROM pg_class c WHERE c.oid = $1::regclass`, rel, expr).Scan(&rows, &hasIndex)
		} else {
			err = tx.QueryRow(ctx, `SELECT c.reltuples::float8,
				EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
				        WHERE i.indrelid = c.oid AND a.attname = $2)
				FROM pg_class c WHERE c.oid = $1::regclass`, rel, unquote(cols[0])).Scan(&rows, &hasIndex)
		}
		if err != nil {
			return nil, err
		}
		if rows < e.cfg.MinRows {
			// never vacuumed/analyzed (common right after loading dev data:
			// reltuples is -1 on PostgreSQL 14+, 0 before) or stale: count
			// up to MinRows rows, which stays cheap on any table size
			var n float64
			err := tx.QueryRow(ctx, fmt.Sprintf("SELECT count(*)::float8 FROM (SELECT 1 FROM %s LIMIT %d) s", rel, int64(e.cfg.MinRows))).Scan(&n)
			if err != nil {
				return nil, err
			}
			rows = n
		}
		if rows < e.cfg.MinRows {
			continue
		}
		s := &event.Suggestion{Table: sc.Schema + "." + sc.Relation, EstRows: rows}
		for _, c := range cols {
			s.Columns = append(s.Columns, unquote(c))
		}
		if expr != "" {
			s.Columns = []string{expr}
		}
		if hasIndex {
			s.Reason = fmt.Sprintf("sequential scan on %s (~%.0f rows) although an index starting with %s exists; the planner thinks it is not selective enough", s.Table, rows, s.Columns[0])
		} else {
			qcols := make([]string, len(s.Columns))
			for i, c := range s.Columns {
				qcols[i] = pgx.Identifier{c}.Sanitize()
				if simpleIdent.MatchString(c) {
					qcols[i] = c
				}
			}
			if expr != "" {
				qcols = []string{"(" + expr + ")"} // expression indexes need their own parentheses
			}
			tbl := pgx.Identifier{sc.Schema, sc.Relation}.Sanitize()
			if simpleIdent.MatchString(sc.Schema) && simpleIdent.MatchString(sc.Relation) {
				tbl = sc.Schema + "." + sc.Relation
			}
			s.DDL = fmt.Sprintf("CREATE INDEX CONCURRENTLY ON %s (%s);", tbl, strings.Join(qcols, ", "))
			s.Reason = fmt.Sprintf("sequential scan on %s (~%.0f rows) filtering on %s, run once per repetition; the index also adds a little work to every write on the table", s.Table, rows, strings.Join(s.Columns, ", "))
		}
		if best == nil || s.EstRows > best.EstRows {
			best = s
		}
	}
	return best, nil
}

var simpleIdent = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// Scan is a sequential scan node of a plan.
type Scan struct {
	Schema, Relation, Alias, Filter string
	Rows                            float64
}

type planNode struct {
	NodeType string `json:"Node Type"`
	Relation string `json:"Relation Name"`
	Schema   string `json:"Schema"`
	Alias    string `json:"Alias"`
	Filter   string `json:"Filter"`
	// YugabyteDB pushes filters down to its storage layer and reports them
	// as "Storage Filter" (older releases: "Remote Filter")
	StorageFilter string     `json:"Storage Filter"`
	RemoteFilter  string     `json:"Remote Filter"`
	Rows          float64    `json:"Plan Rows"`
	Plans         []planNode `json:"Plans"`
}

// SeqScans extracts sequential scans with a filter from EXPLAIN (FORMAT JSON).
func SeqScans(planJSON []byte) ([]Scan, error) {
	var doc []struct {
		Plan planNode `json:"Plan"`
	}
	if err := json.Unmarshal(planJSON, &doc); err != nil {
		return nil, err
	}
	var out []Scan
	var walk func(n planNode)
	walk = func(n planNode) {
		filter := n.Filter
		if filter == "" {
			filter = n.StorageFilter
		}
		if filter == "" {
			filter = n.RemoteFilter
		}
		if n.NodeType == "Seq Scan" && filter != "" && n.Relation != "" {
			schema := n.Schema
			if schema == "" {
				schema = "public"
			}
			out = append(out, Scan{Schema: schema, Relation: n.Relation, Alias: n.Alias, Filter: filter, Rows: n.Rows})
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	for _, d := range doc {
		walk(d.Plan)
	}
	return out, nil
}

var (
	identPart  = `(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`
	funcBefore = regexp.MustCompile(`[A-Za-z0-9_]\($`)
	revCondRe  = regexp.MustCompile(`(?:\$\d+|'(?:[^']|'')*'|-?\d+(?:\.\d+)?)(?:::[a-z][a-z ]*(?:\[\])?)?\s*(=|<>|!=|<=|>=|<|>)\s*\(*(` + identPart + `(?:\.` + identPart + `)*)`)
	condRe     = regexp.MustCompile(`(` + identPart + `(?:\.` + identPart + `)*)\)?(?:::[a-z][a-z ]*(?:\[\])?)?\)?\s*(=|<>|!=|<=|>=|<|>|~~)\s*(?:ANY\s*)?\(?\s*(\$\d+|'|-?\d|NULL|true|false)`)
)

// FilterColumns returns the columns of a scan filter worth indexing,
// equality columns first. ok is false when the filter has an OR.
func FilterColumns(filter string) (cols []string, ok bool) {
	if strings.Contains(filter, " OR ") {
		return nil, false
	}
	type cond struct {
		pos     int
		path    string
		op      string
		badPrev bool
	}
	var conds []cond
	for _, ix := range condRe.FindAllStringSubmatchIndex(filter, -1) {
		conds = append(conds, cond{pos: ix[2], path: filter[ix[2]:ix[3]], op: filter[ix[4]:ix[5]],
			badPrev: funcBefore.MatchString(filter[:ix[2]])})
	}
	for _, ix := range revCondRe.FindAllStringSubmatchIndex(filter, -1) {
		rest := filter[ix[5]:]
		conds = append(conds, cond{pos: ix[4], path: filter[ix[4]:ix[5]], op: filter[ix[2]:ix[3]],
			badPrev: strings.HasPrefix(rest, "(")})
	}
	sort.Slice(conds, func(i, j int) bool { return conds[i].pos < conds[j].pos })
	var eq, rng []string
	seen := map[string]bool{}
	for _, c := range conds {
		if c.badPrev {
			continue // expression such as lower(email): needs an expression index
		}
		path := splitPath(c.path)
		col := path[len(path)-1]
		if seen[col] || c.op == "<>" || c.op == "!=" {
			continue
		}
		seen[col] = true
		if c.op == "=" {
			eq = append(eq, col)
		} else {
			rng = append(rng, col)
		}
	}
	return append(eq, rng...), true
}

var exprRe = regexp.MustCompile(`(?i)\b(lower|upper)\(\(?(` + identPart + `(?:\.` + identPart + `)*)\)?(?:::[a-z][a-z ]*)?\)\s*=\s*(?:\$\d+|')`)

// FilterExpressions returns lower(col) / upper(col) equality expressions of
// a scan filter, which a plain column index cannot serve.
func FilterExpressions(filter string) []string {
	if strings.Contains(filter, " OR ") {
		return nil
	}
	var out []string
	for _, m := range exprRe.FindAllStringSubmatch(filter, -1) {
		path := splitPath(m[2])
		col := path[len(path)-1]
		if !simpleIdent.MatchString(col) {
			col = pgx.Identifier{unquote(col)}.Sanitize()
		}
		out = append(out, strings.ToLower(m[1])+"("+col+")")
	}
	return out
}

func splitPath(p string) []string {
	var out []string
	cur := strings.Builder{}
	inQ := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '"' {
			inQ = !inQ
		}
		if c == '.' && !inQ {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	return append(out, cur.String())
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return s
}

// operandKeywords are words after which a ? stands where a value goes.
var operandKeywords = map[string]bool{
	"select": true, "where": true, "and": true, "or": true, "not": true, "limit": true,
	"offset": true, "between": true, "like": true, "ilike": true, "in": true, "any": true,
	"all": true, "when": true, "then": true, "else": true, "case": true, "values": true,
	"set": true, "is": true, "from": true, "join": true, "by": true, "having": true,
}

// hasValuePlaceholder reports whether sql has a ? in a value's place
// (= ?, LIMIT ?, IN (?...)), as in a fingerprint or redacted text. PostgreSQL
// has no ? placeholders; its jsonb operators ? ?| ?& follow an operand, so
// "data ? 'key'" is not one. Strings, quoted identifiers, dollar quotes and
// comments are skipped.
func hasValuePlaceholder(sql string) bool {
	prev := "" // previous token: a word (lower-cased), or a single symbol
	n := len(sql)
	for i := 0; i < n; i++ {
		c := sql[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		case c == '-' && i+1 < n && sql[i+1] == '-':
			for i < n && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && sql[i+1] == '*':
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 {
				return false
			}
			i += j + 3
		case c == '\'' || c == '"':
			for i++; i < n; i++ {
				if sql[i] == c {
					if i+1 < n && sql[i+1] == c {
						i++
						continue
					}
					break
				}
			}
			prev = "lit"
		case c == '$' && i+1 < n && (sql[i+1] == '$' || isWordStart(sql[i+1])):
			j := strings.IndexByte(sql[i+1:], '$')
			if j < 0 {
				return false
			}
			tag := sql[i : i+j+2]
			k := strings.Index(sql[i+len(tag):], tag)
			if k < 0 {
				return false
			}
			i += len(tag) + k + len(tag) - 1
			prev = "lit"
		case isWordStart(c) || c >= '0' && c <= '9':
			j := i
			for j < n && (isWordStart(sql[j]) || sql[j] >= '0' && sql[j] <= '9' || sql[j] == '$') {
				j++
			}
			prev = strings.ToLower(sql[i:j])
			i = j - 1
		case c == '?':
			if i+1 < n && (sql[i+1] == '|' || sql[i+1] == '&' || sql[i+1] == '-' || sql[i+1] == '#') {
				prev = "?" // jsonb ?| ?& or geometric ?- ?# operators
				i++
				continue
			}
			if prev == "" || operandKeywords[prev] || len(prev) == 1 && strings.ContainsRune("=<>(,+-*/%[", rune(prev[0])) {
				return true
			}
			prev = "?"
		default:
			prev = string(c)
		}
	}
	return false
}

func isWordStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
