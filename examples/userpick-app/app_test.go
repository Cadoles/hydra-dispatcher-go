package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// emulated is the dispatcher's emulated API; bodies keeps each accept's body
// by path. A read of the challenge "gone" answers 410, as a replay does.
func emulated(t *testing.T, bodies map[string]map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := strings.TrimPrefix(r.URL.Path, "/admin/oauth2/auth/requests/")
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.RawQuery, "=gone") {
			w.WriteHeader(http.StatusGone)
			_, _ = io.WriteString(w, `{"redirect_to":"http://dispatcher.test/replayed"}`)
			return
		}
		switch r.Method + " " + path {
		case "GET login":
			_, _ = io.WriteString(w, `{"subject":"","x_dispatcher_restart_url":"http://dispatcher.test/?restart"}`)
		case "GET consent":
			_, _ = io.WriteString(w, `{"subject":"bob","requested_scope":["openid","email"]}`)
		case "GET logout":
			_, _ = io.WriteString(w, `{}`)
		case "PUT login/accept", "PUT consent/accept", "PUT logout/accept":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			bodies[path] = b
			_, _ = io.WriteString(w, `{"redirect_to":"http://dispatcher.test/`+path+`"}`)
		default:
			t.Errorf("emulated API: %s %s", r.Method, r.URL.Path)
		}
	}))
}

func setup(t *testing.T) (http.Handler, map[string]map[string]any) {
	bodies := map[string]map[string]any{}
	srv := emulated(t, bodies)
	t.Cleanup(srv.Close)
	h, err := newApp(options{AdminURL: srv.URL, Users: []string{"alice", "bob"}, Domain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	return h, bodies
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLogin(t *testing.T) {
	h, bodies := setup(t)
	w := serve(h, httptest.NewRequest(http.MethodGet, "/login?login_challenge=c1", nil))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `value="alice"`) || !strings.Contains(body, `value="bob"`) || !strings.Contains(body, "http://dispatcher.test/?restart") {
		t.Fatalf("page: %d %s", w.Code, body)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(body)
	cookie := w.Result().Cookies()
	if csrf == nil || len(cookie) != 1 {
		t.Fatalf("no form token: %s", body)
	}
	post := func(subject, token string) *httptest.ResponseRecorder {
		form := url.Values{"login_challenge": {"c1"}, "csrf": {token}, "subject": {subject}}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie[0])
		return serve(h, r)
	}

	if w := post("bob", strings.Repeat("0", 64)); w.Code != http.StatusForbidden || bodies["login/accept"] != nil {
		t.Errorf("another token: %d, accepted %v", w.Code, bodies["login/accept"])
	}
	if w := post("mallory", csrf[1]); w.Code != http.StatusUnprocessableEntity || bodies["login/accept"] != nil {
		t.Errorf("a user not offered: %d, accepted %v", w.Code, bodies["login/accept"])
	}
	w = post("bob", csrf[1])
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://dispatcher.test/login/accept" {
		t.Fatalf("accept: %d %s", w.Code, w.Header().Get("Location"))
	}
	if got := bodies["login/accept"]["subject"]; got != "bob" {
		t.Errorf("accepted subject = %v, want bob", got)
	}
}

func TestConsent(t *testing.T) {
	h, bodies := setup(t)
	w := serve(h, httptest.NewRequest(http.MethodGet, "/consent?consent_challenge=c2", nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://dispatcher.test/consent/accept" {
		t.Fatalf("consent: %d %s", w.Code, w.Header().Get("Location"))
	}
	got, _ := json.Marshal(bodies["consent/accept"])
	want := `{"grant_access_token_audience":[],"grant_scope":["openid","email"],"session":{"id_token":{"email":"bob@example.test","email_verified":true,"name":"bob","preferred_username":"bob"}}}`
	if string(got) != want {
		t.Errorf("consent accept = %s, want %s", got, want)
	}
}

func TestLogout(t *testing.T) {
	h, bodies := setup(t)
	w := serve(h, httptest.NewRequest(http.MethodGet, "/logout?logout_challenge=c3", nil))
	if _, accepted := bodies["logout/accept"]; w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://dispatcher.test/logout/accept" || !accepted {
		t.Fatalf("logout: %d %s, accepted %v", w.Code, w.Header().Get("Location"), accepted)
	}
}

// A request already handled is read with 410 and its redirect_to, which the
// app follows (a reload, a double submission).
func TestReplay(t *testing.T) {
	h, bodies := setup(t)
	for _, u := range []string{"/login?login_challenge=gone", "/consent?consent_challenge=gone", "/logout?logout_challenge=gone"} {
		w := serve(h, httptest.NewRequest(http.MethodGet, u, nil))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://dispatcher.test/replayed" {
			t.Errorf("%s: %d %s", u, w.Code, w.Header().Get("Location"))
		}
	}
	if len(bodies) != 0 {
		t.Errorf("accepted on a replay: %v", bodies)
	}
}

func TestNoChallenge(t *testing.T) {
	h, _ := setup(t)
	if w := serve(h, httptest.NewRequest(http.MethodGet, "/login", nil)); w.Code != http.StatusBadGateway {
		t.Errorf("no challenge: %d", w.Code)
	}
}
