package fingerprint

import "testing"

func TestTags(t *testing.T) {
	tp := "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	cases := []struct {
		sql   string
		want  map[string]string
		route string
	}{
		{"SELECT 1 /*controller='posts',action='index',traceparent='" + tp + "'*/", map[string]string{"controller": "posts", "action": "index", "traceparent": tp}, "posts#index"},
		{"SELECT * FROM t WHERE id = $1 /*route='%2Fapi%2Forders%2F%3Aid',framework='express'*/;", map[string]string{"route": "/api/orders/:id", "framework": "express"}, "/api/orders/:id"},
		{"/*application:Blog,controller:posts,action:show*/ SELECT 1", map[string]string{"application": "Blog", "controller": "posts", "action": "show"}, "posts#show"},
		{"SELECT '/* not a comment */'", nil, ""},
		{"SELECT 1 /* plain note */", nil, ""},
		{"SELECT 1", nil, ""},
	}
	for _, c := range cases {
		got := Tags(c.sql)
		if len(got) != len(c.want) {
			t.Errorf("%q: got %v want %v", c.sql, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%q: %s = %q want %q", c.sql, k, got[k], v)
			}
		}
		if r := Route(got); r != c.route {
			t.Errorf("%q: route %q want %q", c.sql, r, c.route)
		}
	}
	if id := TraceID(map[string]string{"traceparent": tp}); id != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("trace id %q", id)
	}
	if TraceID(map[string]string{"traceparent": "garbage"}) != "" {
		t.Error("bad traceparent accepted")
	}
	if s := Source(map[string]string{"code.filepath": "app/x.py", "code.lineno": "12"}); s != "app/x.py:12" {
		t.Errorf("source %q", s)
	}
}

func FuzzTags(f *testing.F) {
	f.Add("SELECT 1 /*a='b',c='d%2F'*/")
	f.Add("/*a:b,c:d*/ SELECT 1")
	f.Fuzz(func(t *testing.T, s string) {
		tags := Tags(s)
		Route(tags)
		Source(tags)
		TraceID(tags)
	})
}
