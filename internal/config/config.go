// Package config reads .n1scan.yaml: query budgets that a run must stay
// within. Budgets live in a file that code review (CODEOWNERS) protects, so a
// change, or a coding agent, cannot make a failing check pass by quietly
// raising a number in a test.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
	"gopkg.in/yaml.v3"
)

// DefaultPath is read when it exists and --config is not given.
const DefaultPath = ".n1scan.yaml"

// Config is the file's content.
type Config struct {
	// Mode is fail (budgets fail the run with --ci, the default) or warn.
	Mode    string   `yaml:"mode"`
	Budgets []Budget `yaml:"budgets"`
}

// Budget limits one scope: the whole run, or the statements and findings
// tagged with one route (sqlcommenter / query-log tags).
type Budget struct {
	Name  string `yaml:"name"`
	Route string `yaml:"route"`
	// MaxQueries caps the statements in scope.
	MaxQueries *int `yaml:"max_queries"`
	// MaxUniqueQueries caps the distinct query shapes (whole run only).
	MaxUniqueQueries *int `yaml:"max_unique_queries"`
	// MaxN1 caps the N+1 findings in scope (0: none allowed).
	MaxN1 *int `yaml:"max_n1"`
	// MaxBurst caps the largest repetition of any one query in scope.
	MaxBurst *int `yaml:"max_burst"`
	// MaxSlow caps the slow query shapes in scope (--slow threshold).
	MaxSlow *int `yaml:"max_slow"`
}

// Load reads and checks a config file. Unknown keys are an error, so a typo
// never silently disables a budget.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch c.Mode {
	case "":
		c.Mode = "fail"
	case "fail", "warn":
	default:
		return nil, fmt.Errorf("%s: mode must be fail or warn", path)
	}
	for i, bu := range c.Budgets {
		if bu.MaxQueries == nil && bu.MaxUniqueQueries == nil && bu.MaxN1 == nil && bu.MaxBurst == nil && bu.MaxSlow == nil {
			return nil, fmt.Errorf("%s: budget %d sets no limit", path, i+1)
		}
		if bu.Route != "" && bu.MaxUniqueQueries != nil {
			return nil, fmt.Errorf("%s: budget %d: max_unique_queries applies to the whole run only", path, i+1)
		}
		for _, v := range []*int{bu.MaxQueries, bu.MaxUniqueQueries, bu.MaxN1, bu.MaxBurst, bu.MaxSlow} {
			if v != nil && *v < 0 {
				return nil, fmt.Errorf("%s: budget %d: limits cannot be negative", path, i+1)
			}
		}
	}
	return &c, nil
}

// Evaluate checks every budget against a finished run.
func (c *Config) Evaluate(d *report.Document) []report.BudgetResult {
	var out []report.BudgetResult
	for i, b := range c.Budgets {
		name := b.Name
		if name == "" {
			name = "whole run"
			if b.Route != "" {
				name = b.Route
			}
		}
		add := func(metric string, limit *int, actual int) {
			if limit == nil {
				return
			}
			out = append(out, report.BudgetResult{Budget: name, Index: i + 1, Metric: metric, Limit: *limit, Actual: actual, OK: actual <= *limit})
		}
		queries, n1, burst, slow := 0, 0, 0, 0
		if b.Route == "" {
			queries = int(d.Queries)
		} else {
			for _, r := range d.Routes {
				if r.Route == b.Route {
					queries = r.Queries
				}
			}
		}
		for _, f := range d.Findings {
			if b.Route != "" && f.Route != b.Route {
				continue
			}
			switch f.Kind {
			case event.KindNPlusOne:
				n1++
			case event.KindSlow:
				slow++
			}
			if f.MaxBurst > burst {
				burst = f.MaxBurst
			}
		}
		add("max_queries", b.MaxQueries, queries)
		add("max_unique_queries", b.MaxUniqueQueries, d.UniqueQueries)
		add("max_n1", b.MaxN1, n1)
		add("max_burst", b.MaxBurst, burst)
		add("max_slow", b.MaxSlow, slow)
	}
	sort.SliceStable(out, func(i, j int) bool { return !out[i].OK && out[j].OK })
	return out
}
