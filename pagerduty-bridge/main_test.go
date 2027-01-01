package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const (
	pdBody      = `{"event":{"event_type":"incident.triggered","data":{"id":"P1","title":"db down"}}}`
	grafanaBody = `{"status":"firing","title":"High error rate","alerts":[{"status":"firing","labels":{"alertname":"errors"}}]}`
)

type fakeSessions struct{ prompts []string }

func (f *fakeSessions) create(prompt string) (string, error) {
	f.prompts = append(f.prompts, prompt)
	return "https://app.devin.ai/sessions/secret-session", nil
}

func newTestBridge(pdSecret, grafanaSecret string) (*bridge, *fakeSessions) {
	f := &fakeSessions{}
	return &bridge{pagerDutySecret: pdSecret, grafanaSecret: grafanaSecret, createSession: f.create}, f
}

func post(t *testing.T, h http.Handler, path, body, secret string, setHeader bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if setHeader {
		req.Header.Set("X-Webhook-Secret", secret)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var endpoints = []struct {
	path string
	body string
}{
	{"/pagerduty", pdBody},
	{"/grafana", grafanaBody},
}

func TestMissingEnvsRequiresWebhookSecrets(t *testing.T) {
	env := map[string]string{"DEVIN_API_KEY": "k", "DEVIN_ORG_ID": "o"}
	got := missingEnvs(func(k string) string { return env[k] })
	want := []string{"PAGERDUTY_WEBHOOK_SECRET", "GRAFANA_WEBHOOK_SECRET"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("missingEnvs = %v, want %v", got, want)
	}

	env["PAGERDUTY_WEBHOOK_SECRET"] = "a"
	env["GRAFANA_WEBHOOK_SECRET"] = "b"
	if got := missingEnvs(func(k string) string { return env[k] }); len(got) != 0 {
		t.Fatalf("missingEnvs = %v, want none", got)
	}
}

func TestRejectsMissingOrWrongSecret(t *testing.T) {
	for _, ep := range endpoints {
		cases := []struct {
			name      string
			header    string
			setHeader bool
		}{
			{"no header", "", false},
			{"empty header", "", true},
			{"wrong header", "wrong", true},
			{"prefix of secret", "s3cre", true},
		}
		for _, tc := range cases {
			t.Run(ep.path+"/"+tc.name, func(t *testing.T) {
				b, f := newTestBridge("s3cret", "s3cret")
				rec := post(t, b.routes(), ep.path, ep.body, tc.header, tc.setHeader)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", rec.Code)
				}
				if len(f.prompts) != 0 {
					t.Fatalf("session created for unauthorized request")
				}
			})
		}
	}
}

func TestFailsClosedWhenSecretUnset(t *testing.T) {
	for _, ep := range endpoints {
		for _, setHeader := range []bool{false, true} {
			b, f := newTestBridge("", "")
			rec := post(t, b.routes(), ep.path, ep.body, "", setHeader)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s (header=%v): status = %d, want 401", ep.path, setHeader, rec.Code)
			}
			if len(f.prompts) != 0 {
				t.Fatalf("%s: session created with unset secret", ep.path)
			}
		}
	}
}

func TestSecretsAreNotInterchangeable(t *testing.T) {
	b, f := newTestBridge("pd-secret", "grafana-secret")
	if rec := post(t, b.routes(), "/grafana", grafanaBody, "pd-secret", true); rec.Code != http.StatusUnauthorized {
		t.Fatalf("grafana with pagerduty secret: status = %d, want 401", rec.Code)
	}
	if rec := post(t, b.routes(), "/pagerduty", pdBody, "grafana-secret", true); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pagerduty with grafana secret: status = %d, want 401", rec.Code)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("session created with the wrong endpoint's secret")
	}
}

func TestAcceptsValidSecretWithoutLeakingSessionURL(t *testing.T) {
	for _, ep := range endpoints {
		b, f := newTestBridge("s3cret", "s3cret")
		rec := post(t, b.routes(), ep.path, ep.body, "s3cret", true)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status = %d, want 201 (body %q)", ep.path, rec.Code, rec.Body.String())
		}
		if len(f.prompts) != 1 {
			t.Fatalf("%s: sessions created = %d, want 1", ep.path, len(f.prompts))
		}
		if strings.Contains(rec.Body.String(), "secret-session") {
			t.Fatalf("%s: response leaks session URL: %q", ep.path, rec.Body.String())
		}
	}
}

func TestRejectsOversizedBody(t *testing.T) {
	big := `{"status":"firing","message":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	for _, ep := range endpoints {
		b, f := newTestBridge("s3cret", "s3cret")
		rec := post(t, b.routes(), ep.path, big, "s3cret", true)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s: status = %d, want 413", ep.path, rec.Code)
		}
		if len(f.prompts) != 0 {
			t.Fatalf("%s: session created for oversized body", ep.path)
		}
	}
}

func TestRejectsNonPost(t *testing.T) {
	for _, ep := range endpoints {
		b, f := newTestBridge("s3cret", "s3cret")
		req := httptest.NewRequest(http.MethodGet, ep.path, nil)
		req.Header.Set("X-Webhook-Secret", "s3cret")
		rec := httptest.NewRecorder()
		b.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || len(f.prompts) != 0 {
			t.Fatalf("%s: status = %d, sessions = %d", ep.path, rec.Code, len(f.prompts))
		}
	}
}

func TestAcceptsBearerAuthorization(t *testing.T) {
	cases := []struct {
		auth string
		want int
	}{
		{"Bearer s3cret", http.StatusCreated},
		{"bearer s3cret", http.StatusCreated},
		{"BEARER   s3cret", http.StatusCreated},
		{"Bearers3cret", http.StatusUnauthorized},
		{"Bearer wrong", http.StatusUnauthorized},
		{"Basic s3cret", http.StatusUnauthorized},
		{"s3cret", http.StatusUnauthorized},
		{"Bearer ", http.StatusUnauthorized},
	}
	for _, ep := range endpoints {
		for _, tc := range cases {
			b, f := newTestBridge("s3cret", "s3cret")
			req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.body))
			req.Header.Set("Authorization", tc.auth)
			rec := httptest.NewRecorder()
			b.routes().ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s %q: status = %d, want %d", ep.path, tc.auth, rec.Code, tc.want)
			}
			if tc.want != http.StatusCreated && len(f.prompts) != 0 {
				t.Fatalf("%s %q: session created for unauthorized request", ep.path, tc.auth)
			}
		}
	}

	b, f := newTestBridge("", "")
	req := httptest.NewRequest(http.MethodPost, "/grafana", strings.NewReader(grafanaBody))
	req.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	b.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || len(f.prompts) != 0 {
		t.Fatalf("unset secret with empty bearer: status = %d, sessions = %d", rec.Code, len(f.prompts))
	}
}
