// Package symfonyimport reads the admin accounts and the API clients of the
// database of the Symfony dispatcher, and plans their copy into that of the Go
// (Q116, Q117): bootstrap runs it once, with store.symfony_import_dsn, and so
// does tools/symfonyimport accounts, by hand.
package symfonyimport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	_ "github.com/jackc/pgx/v5/stdlib" // the driver "pgx"

	"github.com/Cadoles/hydra-dispatcher-go/internal/domain"
	"github.com/Cadoles/hydra-dispatcher-go/internal/store"
)

// Author is the updated_by of the clients the import writes.
const Author = "import"

// ErrAbsent is a database of Symfony that is not there, or does not hold its
// accounts: dropped after the window of the switch, or never migrated.
var ErrAbsent = errors.New("the Symfony database is absent, or holds no table of its accounts")

// scopeOrder is the order of the scopes of a client imported, that of the
// admin API.
var scopeOrder = []string{"admin:apps", "admin:flows", "admin:clients", "admin:settings", "admin:read"}

// groupScopes are the scopes of the groups of Symfony (Q94 to Q105, point C):
// admin:config and admin:users translated, a scope of the Go kept.
var groupScopes = map[string][]string{
	"admin:config": {"admin:apps", "admin:flows", "admin:settings", "admin:read"},
	"admin:users":  {"admin:clients"},
}

// Rows are the accounts and the clients of the database of Symfony.
type Rows struct {
	users   []symfonyUser
	clients []symfonyClient
}

type symfonyUser struct {
	username, password, oidcSub string
	superAdmin                  bool
}

type symfonyClient struct {
	id, secret string
	scopeKeys  []string
}

// Read reads the accounts and the clients, with the scope keys of their
// groups, in one read only transaction. A database that does not exist, or
// without the table of the accounts, is ErrAbsent; any other error, a
// password refused or Postgres out of reach, is not.
func Read(ctx context.Context, dsn string) (*Rows, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("the Symfony database: %w", err)
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("the Symfony database: %w", absent(err, "3D000"))
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT username, coalesce(password, ''), coalesce(oidc_sub, ''), super_admin
		FROM dispatcher_admin_user ORDER BY username COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("the Symfony admin accounts: %w", absent(err, "42P01"))
	}
	r := &Rows{}
	for rows.Next() {
		var u symfonyUser
		if err := rows.Scan(&u.username, &u.password, &u.oidcSub, &u.superAdmin); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("the Symfony admin accounts: %w", err)
		}
		r.users = append(r.users, u)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("the Symfony admin accounts: %w", err)
	}

	// Past the accounts, a table missing is no longer an absence: a schema
	// of Symfony the import does not know.
	rows, err = tx.QueryContext(ctx, `SELECT c.id, c.secret,
			coalesce(array_agg(g.scope_key ORDER BY g.scope_key) FILTER (WHERE g.scope_key IS NOT NULL), '{}')
		FROM dispatcher_oauth2_client c
		LEFT JOIN dispatcher_client_group cg ON cg.client_id = c.id
		LEFT JOIN dispatcher_group g ON g.id = cg.group_id
		GROUP BY c.id, c.secret ORDER BY c.id COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("the Symfony API clients: %w", err)
	}
	defer func() { _ = rows.Close() }()
	m := pgtype.NewMap()
	for rows.Next() {
		var c symfonyClient
		if err := rows.Scan(&c.id, &c.secret, m.SQLScanner(&c.scopeKeys)); err != nil {
			return nil, fmt.Errorf("the Symfony API clients: %w", err)
		}
		r.clients = append(r.clients, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("the Symfony API clients: %w", err)
	}
	return r, nil
}

// absent wraps err in ErrAbsent when Postgres answered it with code:
// 3D000, no such database; 42P01, no such table.
func absent(err error, code string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == code {
		return fmt.Errorf("%w: %w", ErrAbsent, err)
	}
	return err
}

// Store is what the import reads and writes of the Go database.
type Store interface {
	Admins(ctx context.Context) ([]store.AdminUser, error)
	APIClients(ctx context.Context) ([]store.APIClient, error)
	CreateAdmin(ctx context.Context, u store.AdminUser) error
	CreateAPIClient(ctx context.Context, by string, c store.APIClient) error
}

// Plan is what the import writes, and why not the rest.
type Plan struct {
	Entries  []Entry
	Users    []store.AdminUser
	Clients  []store.APIClient
	Warnings []string
	Refused  []string
}

// Entry is a line of the import, as bootstrap prints its changes, and its
// write, nil for what is kept or left out.
type Entry struct {
	Line  string
	Write func(ctx context.Context, db Store) error
	// Resource and ID name the write for the audit; Fields, what it sets.
	Resource, ID string
	Fields       []string
}

// PlanImport translates the rows of Symfony and checks them by the rules of
// the domain, against what the Go database holds already: an account or a
// client there is left as it is, a client whose secret is not a bcrypt hash
// left out (Q117).
func PlanImport(ctx context.Context, db Store, r *Rows) (*Plan, error) {
	haveUsers, err := db.Admins(ctx)
	if err != nil {
		return nil, err
	}
	haveClients, err := db.APIClients(ctx)
	if err != nil {
		return nil, err
	}
	p := &Plan{}
	for _, su := range r.users {
		u := store.AdminUser{Username: su.username, PasswordHash: su.password, OIDCSub: su.oidcSub, Role: domain.RoleViewer}
		if su.superAdmin {
			u.Role = domain.RoleAdmin
		}
		if v := domain.Collect(u.Check); v != nil {
			for _, x := range v {
				p.Refused = append(p.Refused, fmt.Sprintf("admin account %q: %s: %s", su.username, x.Field, x.Message))
			}
			continue
		}
		if slices.ContainsFunc(haveUsers, func(h store.AdminUser) bool { return h.Username == u.Username }) {
			p.Entries = append(p.Entries, Entry{Line: fmt.Sprintf("keep    admin_user %s (in the Go database already: left as it is)", u.Username)})
			continue
		}
		// The column is unique: the database refused it in the middle of the
		// writes (revue R38).
		if i := slices.IndexFunc(haveUsers, func(h store.AdminUser) bool { return u.OIDCSub != "" && h.OIDCSub == u.OIDCSub }); i >= 0 {
			p.Refused = append(p.Refused, fmt.Sprintf("admin account %q: its oidc_sub is that of the account %q of the Go database", u.Username, haveUsers[i].Username))
			continue
		}
		p.Users = append(p.Users, u)
		fields := []string{"role"}
		if u.PasswordHash != "" {
			fields = append(fields, "password")
		}
		if u.OIDCSub != "" {
			fields = append(fields, "oidc_sub")
		}
		p.Entries = append(p.Entries, Entry{Line: fmt.Sprintf("create  admin_user %s (%s)", u.Username, u.Role),
			Resource: "admin-users", ID: u.Username, Fields: fields,
			Write: func(ctx context.Context, db Store) error { return db.CreateAdmin(ctx, u) }})
	}
	for _, sc := range r.clients {
		if !domain.IsHash(sc.secret) {
			// Q117: Symfony's CLI kept it in clear; the client never got a token.
			p.Warnings = append(p.Warnings, fmt.Sprintf("API client %s left out: its secret is not a bcrypt hash (kept in clear by Symfony's CLI, it never got a token)", sc.id))
			p.Entries = append(p.Entries, Entry{Line: fmt.Sprintf("skip    api_client %s (its secret is not a hash)", sc.id)})
			continue
		}
		c := store.APIClient{ID: sc.id, SecretHash: sc.secret, Scopes: []string{}}
		for _, key := range sc.scopeKeys {
			switch scopes, ok := groupScopes[key]; {
			case ok:
				c.Scopes = append(c.Scopes, scopes...)
			case slices.Contains(scopeOrder, key):
				c.Scopes = append(c.Scopes, key)
			default:
				p.Warnings = append(p.Warnings, fmt.Sprintf("API client %s: the scope %q of a group of Symfony has no match in the Go: left out", sc.id, key))
			}
		}
		c.Scopes = slices.DeleteFunc(slices.Clone(scopeOrder), func(s string) bool { return !slices.Contains(c.Scopes, s) })
		if len(c.Scopes) == 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("API client %s has no scope: it gets no right until one is given (client update -scopes)", sc.id))
		}
		if v := domain.Collect(c.Check); v != nil {
			for _, x := range v {
				p.Refused = append(p.Refused, fmt.Sprintf("API client %q: %s: %s", sc.id, x.Field, x.Message))
			}
			continue
		}
		if slices.ContainsFunc(haveClients, func(h store.APIClient) bool { return h.ID == c.ID }) {
			p.Entries = append(p.Entries, Entry{Line: fmt.Sprintf("keep    api_client %s (in the Go database already: left as it is)", c.ID)})
			continue
		}
		p.Clients = append(p.Clients, c)
		scopes := strings.Join(c.Scopes, " ")
		if scopes == "" {
			scopes = "no scope"
		}
		p.Entries = append(p.Entries, Entry{Line: fmt.Sprintf("create  api_client %s (%s)", c.ID, scopes),
			Resource: "oauth2-clients", ID: c.ID, Fields: []string{"secret", "scopes"},
			Write: func(ctx context.Context, db Store) error { return db.CreateAPIClient(ctx, Author, c) }})
	}
	return p, nil
}

// Apply writes the entries of the plan, in order; done is called after each
// entry, wrote telling whether it wrote: not with nothing to write, nor for an
// account or a client created in between, by another, left as it is. A stop
// in the middle says what was written by the lines before (revue R38): played
// again, the import keeps it and goes on.
func (p *Plan) Apply(ctx context.Context, db Store, done func(e Entry, wrote bool)) error {
	for _, e := range p.Entries {
		wrote := false
		if e.Write != nil {
			err := e.Write(ctx, db)
			if err != nil && !errors.Is(err, store.ErrExists) {
				return fmt.Errorf("stopped at %q: %w; the lines above were written, play the import again once it is corrected", e.Line, err)
			}
			wrote = err == nil
		}
		done(e, wrote)
	}
	return nil
}
