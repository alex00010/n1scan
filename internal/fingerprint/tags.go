package fingerprint

import (
	"net/url"
	"strings"
)

// Tags returns the key/value tags of a sqlcommenter comment
// (/*route='%2Fapi',traceparent='00-…'*/, values URL-encoded) or of a
// Marginalia / Rails query-log comment (/*application:Blog,controller:posts*/)
// at the end or at the start of a statement. Keys are lower-cased. It returns
// nil when there is no such comment.
func Tags(sql string) map[string]string {
	s := strings.TrimSpace(sql)
	s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	var body string
	switch {
	case strings.HasSuffix(s, "*/"):
		i := strings.LastIndex(s[:len(s)-2], "/*")
		if i < 0 {
			return nil
		}
		body = s[i+2 : len(s)-2]
	case strings.HasPrefix(s, "/*"):
		j := strings.Index(s[2:], "*/")
		if j < 0 {
			return nil
		}
		body = s[2 : 2+j]
	default:
		return nil
	}
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 4096 {
		return nil
	}
	if t := sqlcommenter(body); t != nil {
		return t
	}
	return marginalia(body)
}

// sqlcommenter parses key='value',key='value'.
func sqlcommenter(body string) map[string]string {
	out := map[string]string{}
	for len(body) > 0 {
		eq := strings.Index(body, "='")
		if eq <= 0 {
			return nil
		}
		key := strings.TrimSpace(body[:eq])
		rest := body[eq+2:]
		end := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == '\\' {
				i++
				continue
			}
			if rest[i] == '\'' {
				end = i
				break
			}
		}
		if end < 0 {
			return nil
		}
		val := strings.ReplaceAll(rest[:end], `\'`, `'`)
		if k, err := url.QueryUnescape(key); err == nil {
			key = k
		}
		if v, err := url.QueryUnescape(val); err == nil {
			val = v
		}
		if !validKey(key) {
			return nil
		}
		out[strings.ToLower(key)] = val
		body = strings.TrimSpace(rest[end+1:])
		if body == "" {
			break
		}
		if body[0] != ',' {
			return nil
		}
		body = strings.TrimSpace(body[1:])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// marginalia parses key:value,key:value (values may contain ':' but not ',').
func marginalia(body string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(body, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		k = strings.TrimSpace(k)
		if !ok || !validKey(k) {
			return nil
		}
		out[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c == '_' || c == '.' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// TraceID returns the trace id of a W3C traceparent tag
// (00-<32 hex trace id>-<16 hex span id>-<flags>), or "".
func TraceID(tags map[string]string) string {
	tp := tags["traceparent"]
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || len(parts[1]) != 32 || parts[1] == strings.Repeat("0", 32) {
		return ""
	}
	return parts[1]
}

// RequestKey returns what identifies the request (or job) a statement ran
// for: the trace id of a W3C traceparent, else a request or job id tag (such
// as Rails query_log_tags request_id / job_id). It returns "" when the tags
// carry none.
func RequestKey(tags map[string]string) string {
	if t := TraceID(tags); t != "" {
		return t
	}
	for _, k := range []string{"request_id", "request.id", "requestid", "x_request_id"} {
		if v := tags[k]; v != "" {
			return "request:" + v
		}
	}
	if v := tags["job_id"]; v != "" {
		return "job:" + v
	}
	return ""
}

// Route returns where in the application a statement came from, from the
// usual tag names: the HTTP route, else controller#action, else a job or
// test name. A namespaced controller (Rails :namespaced_controller,
// Marginalia :controller_with_namespace) wins over the bare controller name,
// so admin/reports#index and api/v1/admin/reports#index stay apart.
func Route(tags map[string]string) string {
	if tags == nil {
		return ""
	}
	if r := tags["route"]; r != "" {
		if m := tags["http.method"]; m != "" {
			return m + " " + r
		}
		return r
	}
	c := tags["namespaced_controller"]
	if c == "" {
		c = tags["controller_with_namespace"]
	}
	if c == "" {
		c = tags["controller"]
	}
	if c != "" {
		if a := tags["action"]; a != "" {
			return c + "#" + a
		}
		return c
	}
	for _, k := range []string{"job", "sidekiq_job_class", "n1scan_scope", "test", "endpoint"} {
		if v := tags[k]; v != "" {
			return v
		}
	}
	return ""
}

// Source returns a file:line location from the tags, if any.
func Source(tags map[string]string) string {
	if tags == nil {
		return ""
	}
	if s := tags["source_location"]; s != "" {
		return s
	}
	for _, p := range [][2]string{{"file", "line"}, {"code.filepath", "code.lineno"}, {"code.file.path", "code.line.number"}} {
		if f := tags[p[0]]; f != "" {
			if l := tags[p[1]]; l != "" {
				return f + ":" + l
			}
			return f
		}
	}
	return ""
}
