package adminui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTheme(t *testing.T) {
	r := newRig(t, "http://dispatcher.test")
	b := r.browser()
	is := func(path, theme string) {
		t.Helper()
		if page := b.do(http.MethodGet, path, nil).Body.String(); !strings.Contains(page, `<html lang="en" data-theme="`+theme+`">`) ||
			!strings.Contains(page, `<meta name="color-scheme" content="`+theme+`">`) {
			t.Errorf("%s is not %s:\n%s", path, theme, page)
		}
	}
	is("/admin/login", "dark")
	b.login("alice", password, "")
	is("/admin/flows", "dark")

	for _, c := range []struct{ referer, back string }{
		{"http://dispatcher.test/admin/hydra-clients?after=x&done=saved", "/admin/hydra-clients?after=x"},
		{"http://elsewhere.test/admin/flows", "/admin"},
		{"", "/admin"},
	} {
		b.headers = map[string]string{"Referer": c.referer}
		w := b.do(http.MethodPost, "/admin/theme", url.Values{"csrf": {b.csrf()}, "theme": {"light"}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != c.back {
			t.Errorf("from %q: %d %s", c.referer, w.Code, w.Header().Get("Location"))
		}
	}
	is("/admin/flows", "light")
	if w := b.do(http.MethodPost, "/admin/theme", url.Values{"csrf": {b.csrf()}, "theme": {"pink"}}); w.Code != http.StatusBadRequest {
		t.Errorf("pink: %d", w.Code)
	}
	b.do(http.MethodPost, "/admin/logout", url.Values{"csrf": {b.csrf()}})
	is("/admin/login", "light")
}
