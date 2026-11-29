package app

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Rewritten is the result of pointing a connection string at the proxy.
type Rewritten struct {
	ClientDSN   string // what the application should use (points at the proxy)
	Upstream    string // host:port of the real server
	UpstreamSSL string // disable | prefer | require | verify-full
	ExplainDSN  string // direct connection for EXPLAIN, libpq keys only
}

var libpqKeys = map[string]bool{
	"host": true, "hostaddr": true, "port": true, "dbname": true, "user": true, "password": true,
	"passfile": true, "connect_timeout": true, "sslmode": true, "sslcert": true, "sslkey": true,
	"sslrootcert": true, "sslpassword": true, "sslsni": true, "application_name": true,
	"target_session_attrs": true, "options": true, "service": true, "servicefile": true,
}

func sslFor(mode, host string) string {
	switch mode {
	case "require", "verify-ca":
		return "require"
	case "verify-full":
		return "verify-full"
	case "disable", "allow":
		return "disable"
	}
	// prefer or unset: libpq tries TLS first
	if isLocalHost(host) {
		return "disable"
	}
	return "prefer"
}

func isLocalHost(h string) bool {
	if h == "" || h == "localhost" || strings.HasPrefix(h, "/") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// RewriteDSN points dsn (URL or key=value form) at listen.
func RewriteDSN(dsn, listen string) (Rewritten, error) {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		return rewriteURL(dsn, listen)
	}
	if strings.Contains(dsn, "=") {
		return rewriteKV(dsn, listen)
	}
	return Rewritten{}, fmt.Errorf("unrecognised connection string (want postgres://… or key=value)")
}

func rewriteURL(dsn, listen string) (Rewritten, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return Rewritten{}, err
	}
	hostport := u.Host
	if i := strings.IndexByte(hostport, ','); i >= 0 {
		hostport = hostport[:i] // multi-host: use the first one
	}
	q := u.Query()
	if h := q.Get("host"); h != "" {
		if strings.HasPrefix(h, "/") {
			return Rewritten{}, fmt.Errorf("unix-socket connections are not supported; use a TCP host")
		}
		hostport = h
		q.Del("host")
	}
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	}
	if p := q.Get("port"); p != "" {
		port = p
		q.Del("port")
	}
	if host == "" {
		host = "localhost"
	}
	if port == "" {
		port = "5432"
	}
	mode := q.Get("sslmode")
	r := Rewritten{Upstream: net.JoinHostPort(host, port), UpstreamSSL: sslFor(mode, host)}

	// explain DSN: original target, libpq keys only
	eu := *u
	eu.Host = net.JoinHostPort(host, port)
	eq := url.Values{}
	for k, v := range q {
		if libpqKeys[k] {
			eq[k] = v
		}
	}
	eu.RawQuery = eq.Encode()
	r.ExplainDSN = eu.String()

	cu := *u
	cu.Host = listen
	q.Set("sslmode", "disable")
	for _, k := range []string{"sslrootcert", "sslcert", "sslkey", "sslpassword", "sslaccept"} {
		q.Del(k)
	}
	cu.RawQuery = q.Encode()
	r.ClientDSN = cu.String()
	return r, nil
}

var kvRe = regexp.MustCompile(`(\w+)\s*=\s*('(?:[^'\\]|\\.)*'|\S*)`)

func rewriteKV(dsn, listen string) (Rewritten, error) {
	vals := map[string]string{}
	for _, m := range kvRe.FindAllStringSubmatch(dsn, -1) {
		v := m[2]
		if strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'") && len(v) >= 2 {
			v = strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(v[1 : len(v)-1])
		}
		vals[m[1]] = v
	}
	host := vals["host"]
	if strings.HasPrefix(host, "/") {
		return Rewritten{}, fmt.Errorf("unix-socket connections are not supported; use a TCP host")
	}
	if i := strings.IndexByte(host, ','); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		host = "localhost"
	}
	port := vals["port"]
	if i := strings.IndexByte(port, ','); i >= 0 {
		port = port[:i]
	}
	if port == "" {
		port = "5432"
	}
	r := Rewritten{Upstream: net.JoinHostPort(host, port), UpstreamSSL: sslFor(vals["sslmode"], host)}
	lh, lp, err := net.SplitHostPort(listen)
	if err != nil {
		return Rewritten{}, err
	}
	quote := func(v string) string {
		if v == "" || strings.ContainsAny(v, ` '\`) {
			return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
		}
		return v
	}
	var client, explain []string
	for k, v := range vals {
		switch k {
		case "host", "port", "hostaddr", "sslmode", "sslrootcert", "sslcert", "sslkey", "sslpassword":
		default:
			client = append(client, k+"="+quote(v))
		}
		if libpqKeys[k] && k != "host" && k != "port" && k != "hostaddr" {
			explain = append(explain, k+"="+quote(v))
		}
	}
	client = append(client, "host="+lh, "port="+lp, "sslmode=disable")
	explain = append(explain, "host="+host, "port="+port)
	r.ClientDSN = strings.Join(sorted(client), " ")
	r.ExplainDSN = strings.Join(sorted(explain), " ")
	return r, nil
}

func sorted(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}
