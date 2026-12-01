// Package event holds the types that flow from the proxy to the detector and
// the outputs.
package event

import "time"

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
}

// Kind of a Finding.
const (
	KindNPlusOne  = "n+1"       // same read shape, different values, in a burst
	KindDuplicate = "duplicate" // same shape and same values, in a burst
	KindBatchable = "batchable" // INSERT/UPDATE/DELETE/MERGE once per row, in a burst
)

// Finding is a burst of repeated statements reported by the detector.
type Finding struct {
	ID          int64         `json:"id"`
	Kind        string        `json:"kind"`
	ConnID      int64         `json:"conn"`
	Fingerprint string        `json:"fingerprint"`
	FirstSQL    string        `json:"first_sql"`
	RawSQL      string        `json:"-"`                    // unredacted FirstSQL, for EXPLAIN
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
	Suggestion  *Suggestion   `json:"suggestion,omitempty"`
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
