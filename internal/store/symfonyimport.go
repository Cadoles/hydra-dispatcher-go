package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SymfonyImported is when bootstrap imported the admin accounts and the API
// clients of the Symfony dispatcher (00009), the zero time for never.
func (p *Postgres) SymfonyImported(ctx context.Context) (time.Time, error) {
	var at time.Time
	err := p.db.QueryRowContext(ctx, `SELECT imported_at FROM symfony_import`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return at.UTC(), err
}

// MarkSymfonyImported records that import, of users accounts and clients API
// clients written. A mark already there, by another bootstrap in between, is
// kept.
func (p *Postgres) MarkSymfonyImported(ctx context.Context, users, clients int) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO symfony_import (id, admin_users, api_clients) VALUES (1, $1, $2)
		ON CONFLICT (id) DO NOTHING`, users, clients)
	return err
}
