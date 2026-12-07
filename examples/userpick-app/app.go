package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// options configure the app.
type options struct {
	// AdminURL is the dispatcher's emulated API, as Hydra's admin URL.
	AdminURL string
	// Users are the subjects offered, in order.
	Users []string
	// Domain makes each user's email, <subject>@<Domain>.
	Domain string
	Client *http.Client
	Log    *slog.Logger
}

type app struct{ o options }

func newApp(o options) (http.Handler, error) {
	if len(o.Users) == 0 {
		return nil, errors.New("no user to offer")
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 5 * time.Second}
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	a := &app{o: o}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("GET /consent", a.consent)
	mux.HandleFunc("GET /logout", a.logout)
	return mux, nil
}

// loginRequest is what the app reads of the login request.
type loginRequest struct {
	Subject    string `json:"subject"`
	RestartURL string `json:"x_dispatcher_restart_url"`
}

var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Pick a user</title></head>
<body>
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
{{if .Challenge}}
<h1>Sign in as</h1>
<form method="post" action="login">
<input type="hidden" name="login_challenge" value="{{.Challenge}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{range .Users}}<p><button name="subject" value="{{.}}"{{if eq . $.Subject}} autofocus{{end}}>{{.}}</button></p>
{{end}}</form>
{{if .RestartURL}}<p><a href="{{.RestartURL}}">Another way to sign in</a></p>{{end}}
{{end}}
</body></html>`))

type view struct {
	Challenge, CSRF, Error, Subject, RestartURL string
	Users                                       []string
}

const (
	csrfCookie = "userpick_app_csrf"
	restart    = "This sign-in cannot go on: start again from the application."
)

func (a *app) csrf(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 64 {
		return c.Value
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand never fails
	v := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil})
	return v
}

func sameCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	return err == nil && len(c.Value) == 64 && subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) == 1
}

func (a *app) render(w http.ResponseWriter, status int, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = page.Execute(w, v)
}

func (a *app) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.o.Log.WarnContext(r.Context(), what, "err", err)
	a.render(w, http.StatusBadGateway, view{Error: restart})
}

// loginPage lists the users. A later step of a flow has a subject already:
// it is the one offered first.
func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("login_challenge")
	var req loginRequest
	done, err := a.admin(r.Context(), http.MethodGet, "login", "login_challenge", challenge, nil, &req)
	switch {
	case err != nil:
		a.fail(w, r, "login request unreadable", err)
	case done != "":
		http.Redirect(w, r, done, http.StatusSeeOther)
	default:
		a.render(w, http.StatusOK, view{Challenge: challenge, CSRF: a.csrf(w, r), Subject: req.Subject, RestartURL: req.RestartURL, Users: a.o.Users})
	}
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	challenge := r.PostFormValue("login_challenge")
	subject := r.PostFormValue("subject")
	switch {
	case !sameCSRF(r):
		a.render(w, http.StatusForbidden, view{Error: "The form expired: go back and try again."})
		return
	case !slices.Contains(a.o.Users, subject):
		a.render(w, http.StatusUnprocessableEntity, view{Error: "Unknown user."})
		return
	}
	var done string
	_, err := a.admin(r.Context(), http.MethodPut, "login/accept", "login_challenge", challenge, map[string]any{"subject": subject}, &done)
	if err != nil {
		a.fail(w, r, "login accept failed", err)
		return
	}
	http.Redirect(w, r, done, http.StatusSeeOther)
}

// consent grants what the client asked, with the user's claims.
func (a *app) consent(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("consent_challenge")
	var req struct {
		Subject  string   `json:"subject"`
		Scope    []string `json:"requested_scope"`
		Audience []string `json:"requested_access_token_audience"`
	}
	done, err := a.admin(r.Context(), http.MethodGet, "consent", "consent_challenge", challenge, nil, &req)
	if err == nil && done == "" {
		_, err = a.admin(r.Context(), http.MethodPut, "consent/accept", "consent_challenge", challenge, map[string]any{
			"grant_scope":                 nonNil(req.Scope),
			"grant_access_token_audience": nonNil(req.Audience),
			"session":                     map[string]any{"id_token": a.claims(req.Subject)},
		}, &done)
	}
	if err != nil {
		a.fail(w, r, "consent failed", err)
		return
	}
	http.Redirect(w, r, done, http.StatusSeeOther)
}

func (a *app) claims(subject string) map[string]any {
	return map[string]any{
		"email":              subject + "@" + a.o.Domain,
		"email_verified":     true,
		"name":               subject,
		"preferred_username": subject,
	}
}

// logout accepts: the app keeps no session of its own.
func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("logout_challenge")
	var req struct{}
	done, err := a.admin(r.Context(), http.MethodGet, "logout", "logout_challenge", challenge, nil, &req)
	if err == nil && done == "" {
		_, err = a.admin(r.Context(), http.MethodPut, "logout/accept", "logout_challenge", challenge, nil, &done)
	}
	if err != nil {
		a.fail(w, r, "logout failed", err)
		return
	}
	http.Redirect(w, r, done, http.StatusSeeOther)
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// admin calls the emulated API on /admin/oauth2/auth/requests/<path>. A read
// answers into, or the redirect_to of a request already handled (410, a
// replay): then done is it. An accept's redirect_to goes into *into, a
// *string.
func (a *app) admin(ctx context.Context, method, path, param, challenge string, body, into any) (done string, err error) {
	if challenge == "" {
		return "", fmt.Errorf("no %s", param)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		rd = bytes.NewReader(b)
	}
	u := a.o.AdminURL + "/admin/oauth2/auth/requests/" + path + "?" + url.Values{param: {challenge}}.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return "", err
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.o.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var redirect struct {
		RedirectTo string `json:"redirect_to"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	switch {
	case method == http.MethodGet && resp.StatusCode == http.StatusGone:
		if err := dec.Decode(&redirect); err != nil || redirect.RedirectTo == "" {
			return "", fmt.Errorf("%s %s: 410 without redirect_to", method, path)
		}
		return redirect.RedirectTo, nil
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("%s %s: status %d", method, path, resp.StatusCode)
	case method == http.MethodGet:
		return "", dec.Decode(into)
	}
	if err := dec.Decode(&redirect); err != nil || redirect.RedirectTo == "" {
		return "", fmt.Errorf("%s %s: no redirect_to", method, path)
	}
	*into.(*string) = redirect.RedirectTo
	return "", nil
}
