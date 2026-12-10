// Package event holds the types that flow from the proxy to the detector and
// the outputs.
package event

import (
	"time"

	"github.com/alex00010/n1scan/internal/lineage"
)

// Query is one completed statement execution seen on the wire.
type Query struct {
	ConnID      int64         `json:"conn"`
	App         string        `json:"app,omitempty"`
	Database    string        `json:"db,omitempty"`
	User        string        `json:"user,omitempty"`
	SQL         string        `json:"sql"`
	RawSQL      string        `json:"-"` // original text when SQL was redacted (used for EXPLAIN only)
	RedactedSQL string        `json:"-"` // SQL with values hidden, computed with the fingerprint
	Fingerprint string        `json:"fingerprint"`
	Params      []string      `json:"params,omitempty"`
	ValuesKey   uint64        `json:"-"` // hash of literal/parameter values
	Extended    bool          `json:"extended"`
	Start       time.Time     `json:"start"`
	Duration    time.Duration `json:"duration_ns"`
	Tag         string        `json:"tag,omitempty"`
	Err         string        `json:"error,omitempty"`
	// Tags from a sqlcommenter or query-log comment (route, traceparent, ...)
	Tags map[string]string `json:"tags,omitempty"`
	// ParamHashes are salted hashes of the parameter (or literal) values,
	// Sample the hashed first rows of the result; both feed lineage.
	ParamHashes []uint64        `json:"-"`
	Sample      *lineage.Sample `json:"-"`
}

// Kind of a Finding.
const (
	KindNPlusOne  = "n+1"       // same read shape, different values, in a burst
	KindDuplicate = "duplicate" // same shape and same values, in a burst
	KindBatchable = "batchable" // INSERT/UPDATE/DELETE/MERGE once per row, in a burst
	// KindParallel: the same lookup from independent, overlapping requests on
	// several connections, with no query on the wire that its values came from.
	KindParallel = "parallel"
	// KindPagination: each execution's parameter came out of the previous
	// execution's rows (keyset pagination, cursor walks).
	KindPagination = "pagination"
	// KindSlow: one execution took at least the --slow threshold. Reported per
	// query shape, not per burst; never fails --ci unless asked for.
	KindSlow = "slow"
)

// Finding is a burst of repeated statements reported by the detector.
type Finding struct {
	ID          int64         `json:"id"`
	Kind        string        `json:"kind"`
	ConnID      int64         `json:"conn"`
	Fingerprint string        `json:"fingerprint"`
	FirstSQL    string        `json:"first_sql"`
	RawSQL      string        `json:"-"`                    // unredacted FirstSQL, for EXPLAIN
	Database    string        `json:"-"`                    // database the burst ran in, for EXPLAIN
	ParentSQL   string        `json:"parent_sql,omitempty"` // statement that ran just before the burst (the "1")
	LastSQL     string        `json:"last_sql"`
	FirstParams []string      `json:"first_params,omitempty"`
	LastParams  []string      `json:"last_params,omitempty"`
	Count       int           `json:"count"`
	Distinct    int           `json:"distinct_values"`
	Total       time.Duration `json:"total_ns"` // summed statement time
	Span        time.Duration `json:"span_ns"`  // first start to last end
	First       time.Time     `json:"first"`
	Last        time.Time     `json:"last"`
	Final       bool          `json:"final"` // burst is over, numbers won't change
	Lineage     *Lineage      `json:"lineage,omitempty"`
	// Withdrawn marks a final event for a burst reported live that turned out
	// to be a kind that is not reported (parallel, pagination without --all).
	Withdrawn  bool        `json:"withdrawn,omitempty"`
	Route      string      `json:"route,omitempty"`  // from sqlcommenter / query-log tags
	Source     string      `json:"source,omitempty"` // file:line from tags
	Suggestion *Suggestion `json:"suggestion,omitempty"`
}

// Lineage is evidence that the loop's parameter values came out of the
// parent query's result.
type Lineage struct {
	Param   int    `json:"param"`  // 1-based position of the parameter ($1)
	Column  string `json:"column"` // column of the parent result
	Matched int    `json:"matched"`
	Of      int    `json:"of"`
	InOrder bool   `json:"in_row_order"`
}

// Suggestion is an index suggestion derived from EXPLAIN.
type Suggestion struct {
	Table     string   `json:"table"`
	Columns   []string `json:"columns"`
	EstRows   float64  `json:"table_rows"`
	DDL       string   `json:"ddl"`
	Reason    string   `json:"reason"`
	PlanError string   `json:"plan_error,omitempty"`
}
