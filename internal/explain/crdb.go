package explain

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/jackc/pgx/v5"
)

// CockroachDB speaks the PostgreSQL protocol but has its own EXPLAIN: no
// FORMAT JSON and no GENERIC_PLAN, a text plan instead, and its optimizer
// writes index recommendations at the end. n1scan reads those.

// suggestCRDB explains sql on CockroachDB. A parameterised statement is
// prepared and executed with placeholder values of the right types (0, ”,
// ...): the recommendation depends on the predicate's shape, not on its value,
// and NULL would let the optimizer drop the scan altogether.
func (e *Explainer) suggestCRDB(ctx context.Context, sql string) (*event.Suggestion, error) {
	tx, err := e.conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", e.cfg.Timeout.Milliseconds())); err != nil {
		return nil, err
	}
	stmt := "EXPLAIN " + sql
	if placeholder.MatchString(sql) {
		if _, err := tx.Conn().PgConn().Exec(ctx, "PREPARE n1scan_explain AS "+sql).ReadAll(); err != nil {
			return nil, fmt.Errorf("PREPARE for EXPLAIN: %w", err)
		}
		defer func() {
			tx.Rollback(context.Background())
			e.conn.PgConn().Exec(context.Background(), "DEALLOCATE n1scan_explain").ReadAll()
		}()
		var types []string
		if err := tx.QueryRow(ctx, "SELECT parameter_types::text[] FROM pg_prepared_statements WHERE name = 'n1scan_explain'").Scan(&types); err != nil {
			return nil, err
		}
		args := make([]string, len(types))
		for i, t := range types {
			args[i] = sampleValue(t)
		}
		stmt = "EXPLAIN EXECUTE n1scan_explain"
		if len(args) > 0 {
			stmt += "(" + strings.Join(args, ", ") + ")"
		}
	}
	res, err := tx.Conn().PgConn().Exec(ctx, stmt).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(res) != 1 {
		return nil, fmt.Errorf("unexpected EXPLAIN output")
	}
	var lines []string
	for _, r := range res[0].Rows {
		if len(r) > 0 {
			lines = append(lines, string(r[0]))
		}
	}
	return CRDBSuggestion(lines, e.cfg.MinRows), nil
}

// sampleValue is a literal of a CockroachDB type, for EXPLAIN EXECUTE.
func sampleValue(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	cast := "::" + t
	if strings.HasSuffix(t, "[]") {
		return "'{}'" + cast
	}
	switch {
	case strings.HasPrefix(t, "int"), strings.HasPrefix(t, "bigint"), strings.HasPrefix(t, "smallint"),
		strings.HasPrefix(t, "float"), strings.HasPrefix(t, "decimal"), strings.HasPrefix(t, "numeric"),
		t == "real", t == "double precision", t == "oid":
		return "0" + cast
	case t == "bool", t == "boolean":
		return "false"
	case t == "uuid":
		return "'00000000-0000-0000-0000-000000000000'" + cast
	case strings.HasPrefix(t, "timestamp"), t == "date":
		return "'2000-01-01'" + cast
	case t == "jsonb", t == "json":
		return "'{}'" + cast
	case t == "unknown", t == "":
		return "''"
	}
	return "''" + cast
}

var (
	crdbCommand = regexp.MustCompile(`^\s*SQL command:\s*(CREATE INDEX .+)$`)
	crdbRows    = regexp.MustCompile(`estimated row count:\s*([0-9,]+)\s*\(100% of the table`)
	crdbIndexOn = regexp.MustCompile(`(?i)^CREATE INDEX ON (\S+) \((.+?)\)`)
)

// CRDBSuggestion turns CockroachDB's EXPLAIN text into a suggestion: its own
// index recommendation, when the plan scans a whole table of at least
// minRows rows.
func CRDBSuggestion(lines []string, minRows float64) *event.Suggestion {
	var ddl string
	var rows float64
	for _, l := range lines {
		if m := crdbRows.FindStringSubmatch(l); m != nil {
			if n, err := strconv.ParseFloat(strings.ReplaceAll(m[1], ",", ""), 64); err == nil && n > rows {
				rows = n
			}
		}
		if m := crdbCommand.FindStringSubmatch(l); m != nil && ddl == "" {
			ddl = strings.TrimSpace(m[1])
		}
	}
	if ddl == "" || rows < minRows {
		return nil
	}
	s := &event.Suggestion{DDL: ddl, EstRows: rows}
	if m := crdbIndexOn.FindStringSubmatch(ddl); m != nil {
		s.Table = m[1]
		for _, c := range strings.Split(m[2], ",") {
			s.Columns = append(s.Columns, strings.TrimSpace(c))
		}
	}
	if !strings.HasSuffix(s.DDL, ";") {
		s.DDL += ";"
	}
	s.Reason = fmt.Sprintf("full scan of %s (~%.0f rows); index recommended by CockroachDB's optimizer (EXPLAIN), built online without blocking writes", s.Table, rows)
	return s
}
