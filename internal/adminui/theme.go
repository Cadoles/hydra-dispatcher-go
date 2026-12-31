package adminui

import (
	"net/http"
	"net/url"
	"time"
)

const (
	themeCookie = "dispatcher_admin_theme"
	themeDark   = "dark"
	themeLight  = "light"
	themeTTL    = 365 * 24 * time.Hour
)

func (ui *UI) theme(r *http.Request) string {
	if c, err := r.Cookie(ui.prefix + themeCookie); err == nil && c.Value == themeLight {
		return themeLight
	}
	return themeDark
}

func (ui *UI) setTheme(w http.ResponseWriter, r *http.Request, s *current) {
	theme := r.PostFormValue("theme")
	if theme != themeDark && theme != themeLight {
		ui.status(w, r, http.StatusBadRequest, "Bad request", "The theme is dark or light.", s)
		return
	}
	ui.setCookie(w, themeCookie, theme, themeTTL)
	back := ui.base
	if ref, err := url.Parse(r.Header.Get("Referer")); err == nil && ref.Scheme+"://"+ref.Host == ui.origin {
		q := ref.Query()
		q.Del("done") // or the page repeats the notice of an earlier write
		ref.RawQuery = q.Encode()
		back = ui.next(ref.RequestURI())
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}
