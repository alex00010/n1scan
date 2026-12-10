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
		// Rails 7.1+ :namespaced_controller tells /admin/reports from /api/v1/admin/reports
		{"SELECT 1 /*action='index',application='shop',controller='reports',namespaced_controller='admin%2Freports'*/", map[string]string{"action": "index", "application": "shop", "controller": "reports", "namespaced_controller": "admin/reports"}, "admin/reports#index"},
		{"SELECT 1 /*action='index',namespaced_controller='api%2Fv1%2Fadmin%2Freports'*/", map[string]string{"action": "index", "namespaced_controller": "api/v1/admin/reports"}, "api/v1/admin/reports#index"},
		{"/*application:Blog,controller:reports,controller_with_namespace:Admin::ReportsController,action:index*/ SELECT 1", map[string]string{"application": "Blog", "controller": "reports", "controller_with_namespace": "Admin::ReportsController", "action": "index"}, "Admin::ReportsController#index"},
		{"SELECT 1 /*application='shop',sidekiq_job_class='Mailers%3A%3ADeliveryJob'*/", map[string]string{"application": "shop", "sidekiq_job_class": "Mailers::DeliveryJob"}, "Mailers::DeliveryJob"},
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
	for _, c := range []struct {
		tags map[string]string
		want string
	}{
		{map[string]string{"traceparent": tp, "request_id": "r1"}, "0af7651916cd43dd8448eb211c80319c"},
		{map[string]string{"request_id": "9f2c-41"}, "request:9f2c-41"},
		{map[string]string{"job_id": "j7"}, "job:j7"},
		{map[string]string{"controller": "posts"}, ""},
		{nil, ""},
	} {
		if got := RequestKey(c.tags); got != c.want {
			t.Errorf("request key of %v: %q want %q", c.tags, got, c.want)
		}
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
