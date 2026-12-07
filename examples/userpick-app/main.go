// Command userpick-app is a login app for development: a list of users, one
// click signs in as one of them, without a password. Its consent gives each
// user an email, <subject>@<domain>, and a name. Its login_url is
// <origin>/login, its consent_url <origin>/consent, its logout_url
// <origin>/logout. Never in production: anyone signs in as anyone.
//
//	go run ./examples/userpick-app -listen 127.0.0.1:58090 \
//	  -admin-url http://127.0.0.1:58080 -users alice,bob,carol
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "userpick-app:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("userpick-app", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:58090", "address to listen on")
	adminURL := fs.String("admin-url", "", "the dispatcher's emulated API, as Hydra's admin URL")
	users := fs.String("users", "alice,bob,carol", "the subjects offered, comma-separated")
	domain := fs.String("domain", "example.test", "the domain of the users' emails")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *adminURL == "" {
		return fmt.Errorf("-admin-url is required")
	}
	var list []string
	for u := range strings.SplitSeq(*users, ",") {
		if u = strings.TrimSpace(u); u != "" {
			list = append(list, u)
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	h, err := newApp(options{AdminURL: strings.TrimSuffix(*adminURL, "/"), Users: list, Domain: *domain, Log: log})
	if err != nil {
		return err
	}
	log.Info("listening", "address", *listen, "users", list)
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}
