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
	s := CRDBSuggestion(lines, e.cfg.MinRows)
	if s != nil && s.EstRows < e.cfg.MinRows {
		// no statistics yet, or taken before the data was loaded: count up
		// to --min-rows rows of the table the recommendation is for (its
		// name comes from CockroachDB, qualified)
		if s.Table == "" || !crdbTable.MatchString(s.Table) {
			return nil, nil
		}
		n, err := countUpTo(ctx, tx, s.Table, e.cfg.MinRows)
		if err != nil {
			return nil, err
		}
		if n < e.cfg.MinRows {
			return nil, nil
		}
		s.EstRows = n
		crdbReason(s)
		s.Reason = strings.Replace(s.Reason, "(~", "(at least ", 1)
	}
	return s, nil
}

// crdbTable is a qualified table name as CockroachDB prints it in a
// recommendation (db.schema.table, each part a plain or quoted identifier).
var crdbTable = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_$]*|"(?:[^"]|"")+")(?:\.(?:[A-Za-z_][A-Za-z0-9_$]*|"(?:[^"]|"")+")){0,2}$`)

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
// index recommendation, with the row count of the full scan when the table
// has statistics. A count under minRows is checked by the caller.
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
	// rows stays 0 when the table has no statistics yet (fresh data: the plan
	// says "missing stats"); with rows under minRows the caller counts the
	// table, since statistics taken when it was created say it is empty
	if ddl == "" {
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
	crdbReason(s)
	return s
}

func crdbReason(s *event.Suggestion) {
	s.Reason = fmt.Sprintf("full scan of %s (~%.0f rows); index recommended by CockroachDB's optimizer (EXPLAIN), built online without blocking writes", s.Table, s.EstRows)
}

// countUpTo counts a table's rows, stopping at limit (cheap on any size).
func countUpTo(ctx context.Context, tx pgx.Tx, table string, limit float64) (float64, error) {
	var n float64
	err := tx.QueryRow(ctx, fmt.Sprintf("SELECT count(*)::float8 FROM (SELECT 1 FROM %s LIMIT %d) s", table, int64(limit))).Scan(&n)
	return n, err
}
