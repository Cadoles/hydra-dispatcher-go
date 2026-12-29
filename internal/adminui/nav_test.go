package adminui

import (
	"net/http"
	"strings"
	"testing"
)

// The navigation (P25): a menu on the left by sections, as Symfony's
// (EasyAdmin): Configuration, Hydra, Administration, and Developer for the
// documentation of the admin API when it serves it.
func TestNavigation(t *testing.T) {
	r := newRig(t, "http://dispatcher.test")
	b := r.browser()
	b.login("alice", password, "")
	page := b.do(http.MethodGet, "/admin/settings", nil).Body.String()
	for _, want := range []string{`<p class="section">Configuration</p>`, `<p class="section">Administration</p>`,
		`<a href="/admin/settings" aria-current="page">`, `<a href="/admin/log-level">`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s:\n%s", want, page)
		}
	}
	if strings.Contains(page, "/admin/v1/docs") {
		t.Error("the documentation of an API not served")
	}
	r.ui.o.APIDocs = true
	if page := b.do(http.MethodGet, "/admin", nil).Body.String(); !strings.Contains(page, `<p class="section">Developer</p>`) || !strings.Contains(page, `<a href="/admin/v1/docs">`) {
		t.Errorf("no documentation:\n%s", page)
	}
}

// A viewer is offered the apps and the flows alone, and its own account: the
// other screens are the role admin's.
func TestNavigationViewer(t *testing.T) {
	r := newRig(t, "http://dispatcher.test")
	r.ui.o.APIDocs = true
	b := r.browser()
	b.login("victor", password, "")
	page := b.do(http.MethodGet, "/admin/flows", nil).Body.String()
	for _, want := range []string{`href="/admin/flows"`, `href="/admin/apps"`, `href="/admin/account"`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s:\n%s", want, page)
		}
	}
	for _, path := range []string{"/admin/scopes", "/admin/settings", "/admin/hydra-clients", "/admin/accounts", "/admin/clients", "/admin/sso", "/admin/log-level", "/admin/v1/docs"} {
		if strings.Contains(page, `href="`+path+`"`) {
			t.Errorf("a link to %s", path)
		}
	}
}
