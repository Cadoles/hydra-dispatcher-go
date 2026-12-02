//go:build integration

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cadoles/hydra-dispatcher-go/internal/domain"
)

// symfonyDatabase creates an empty database for t beside that of
// cliDatabase, dropped at its end, and gives its DSN and a connection.
func symfonyDatabase(t *testing.T) (string, *sql.DB) {
	t.Helper()
	base, err := url.Parse(os.Getenv("DATABASE_URL"))
	if err != nil || base.Scheme != "postgres" && base.Scheme != "postgresql" {
		t.Fatal("the integration tag needs DATABASE_URL: a postgres:// URL of a Postgres 17 where the tests may create databases")
	}
	admin, err := sql.Open("pgx", base.String())
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "symfony_" + hex.EncodeToString(b)
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	u := *base
	u.Path = "/" + name
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		if _, err := admin.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
		_ = admin.Close()
	})
	return u.String(), db
}

// symfonyTables are the tables of Symfony's accounts and clients, as its
// migrations leave them at d66639e.
const symfonyTables = `
CREATE TABLE dispatcher_admin_user (id SERIAL PRIMARY KEY, username VARCHAR(180) NOT NULL UNIQUE, password VARCHAR(255),
  super_admin BOOLEAN NOT NULL DEFAULT FALSE, oidc_sub VARCHAR(255) DEFAULT NULL UNIQUE);
CREATE TABLE dispatcher_oauth2_client (id VARCHAR(256) NOT NULL PRIMARY KEY, secret VARCHAR(512) NOT NULL);
CREATE TABLE dispatcher_group (id VARCHAR(64) NOT NULL PRIMARY KEY, label VARCHAR(128) NOT NULL, scope_key VARCHAR(64) NOT NULL UNIQUE, description TEXT NOT NULL);
CREATE TABLE dispatcher_client_group (client_id VARCHAR(256) NOT NULL, group_id VARCHAR(64) NOT NULL, PRIMARY KEY (client_id, group_id));
INSERT INTO dispatcher_group VALUES ('operator', 'Operator', 'admin:config', ''), ('admin_users', 'Users', 'admin:users', '');
`

// bcryptOf is a hash as Symfony's NativePasswordHasher writes it, $2y$.
func bcryptOf(t *testing.T, secret string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword(domain.BcryptInput(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(h), "$2a$", "$2y$", 1)
}

// bootstrap imports the accounts and the API clients of Symfony once, after
// the seed: an absent database of Symfony is let go, any other error fails it,
// a refusal writes nothing of the import.
func TestBootstrapImportsSymfony(t *testing.T) {
	keepLoggers(t)
	commandEnv(t)
	godb := cliDatabase(t)
	symfonyDSN, symfony := symfonyDatabase(t)
	exec := func(db *sql.DB, q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := godb.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	bootstrapWith := func(dsn string, args ...string) (string, string, error) {
		t.Helper()
		t.Setenv("DISPATCHER_STORE_SYMFONY_IMPORT_DSN", dsn)
		return onPostgres(t, "", append([]string{"bootstrap"}, args...)...)
	}
	accounts := `SELECT count(*) FROM admin_user`
	marks := `SELECT count(*) FROM symfony_import`

	// Absent: a database that does not exist, then one without the tables.
	u, _ := url.Parse(symfonyDSN)
	u.Path = "/symfony_absent"
	for _, dsn := range []string{u.String(), symfonyDSN} {
		_, errOut, err := bootstrapWith(dsn)
		if err != nil || !strings.Contains(errOut, "symfony_import.absent") || count(accounts) != 0 || count(marks) != 0 {
			t.Fatalf("absent, %s: %v\n%s", dsn, err, errOut)
		}
	}

	exec(symfony, symfonyTables)
	adminHash := bcryptOf(t, "admin")
	exec(symfony, `INSERT INTO dispatcher_admin_user (username, password, super_admin) VALUES ('admin', '`+adminHash+`', TRUE)`)
	exec(symfony, `INSERT INTO dispatcher_admin_user (username, password, super_admin, oidc_sub) VALUES ('alice@example.org', NULL, FALSE, 'sub-1')`)
	exec(symfony, `INSERT INTO dispatcher_oauth2_client VALUES ('ops', '`+bcryptOf(t, "ops-s3cret")+`'), ('plain', 's3cret')`)
	exec(symfony, `INSERT INTO dispatcher_client_group VALUES ('ops', 'operator'), ('ops', 'admin_users')`)
	// Doctrine's parameters, as DATABASE_URL of Symfony holds them, dropped.
	u, _ = url.Parse(symfonyDSN)
	q := u.Query()
	q.Set("serverVersion", "16")
	q.Set("charset", "utf8")
	u.RawQuery = q.Encode()
	withDoctrine := u.String()

	out, errOut, err := bootstrapWith(withDoctrine, "-dry-run")
	if err != nil || !strings.Contains(out, "create  admin_user admin (admin)\n") || count(accounts) != 0 || count(marks) != 0 {
		t.Fatalf("dry run: %v\n%s\n%s", err, out, errOut)
	}

	out, errOut, err = bootstrapWith(withDoctrine)
	if err != nil {
		t.Fatalf("import: %v\n%s", err, errOut)
	}
	for _, line := range []string{
		"create  admin_user admin (admin)\n",
		"create  admin_user alice@example.org (viewer)\n",
		"create  api_client ops (admin:apps admin:flows admin:clients admin:settings admin:read)\n",
		"skip    api_client plain (its secret is not a hash)\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("import: no %q in\n%s", line, out)
		}
	}
	if !strings.Contains(errOut, "symfony_import.done") || !strings.Contains(errOut, "store.symfony_import_dsn: charset, serverVersion dropped") ||
		!strings.Contains(errOut, `"command":"symfony import"`) || strings.Contains(errOut, adminHash) {
		t.Errorf("import, stderr:\n%s", errOut)
	}
	var hash, role, by string
	if err := godb.QueryRow(`SELECT password_hash, role FROM admin_user WHERE username = 'admin'`).Scan(&hash, &role); err != nil || hash != adminHash || role != "admin" {
		t.Errorf("admin: %q %q, %v", hash, role, err)
	}
	if err := godb.QueryRow(`SELECT updated_by FROM api_client WHERE id = 'ops'`).Scan(&by); err != nil || by != "import" {
		t.Errorf("ops: by %q, %v", by, err)
	}
	var users, clients int
	if err := godb.QueryRow(`SELECT admin_users, api_clients FROM symfony_import`).Scan(&users, &clients); err != nil || users != 2 || clients != 1 {
		t.Errorf("mark: %d %d, %v", users, clients, err)
	}

	// Once: an account deleted here does not come back.
	exec(godb, `DELETE FROM admin_user WHERE username = 'alice@example.org'`)
	out, errOut, err = bootstrapWith(symfonyDSN)
	if err != nil || strings.Contains(out, "admin_user") || !strings.Contains(errOut, "symfony_import.done_before") || count(accounts) != 1 {
		t.Fatalf("again: %v\n%s\n%s", err, out, errOut)
	}

	// The mark gone, a client the rules of the Go refuse: nothing written.
	exec(godb, `DELETE FROM symfony_import`)
	exec(symfony, `INSERT INTO dispatcher_oauth2_client VALUES ('bad/id', '`+adminHash+`')`)
	_, errOut, err = bootstrapWith(symfonyDSN)
	if !errors.Is(err, errFailed) || !strings.Contains(errOut, `refused: API client "bad/id": id:`) || count(accounts) != 1 || count(marks) != 0 {
		t.Fatalf("refused: %v\n%s", err, errOut)
	}

	// Another error, a password refused, fails it.
	u, _ = url.Parse(symfonyDSN)
	u.User = url.UserPassword(u.User.Username(), "wrong")
	if _, errOut, err := bootstrapWith(u.String()); err == nil || !strings.Contains(err.Error(), "store.symfony_import_dsn") ||
		strings.Contains(errOut, "symfony_import.absent") || count(marks) != 0 {
		t.Fatalf("a password refused: %v\n%s", err, errOut)
	}
}
