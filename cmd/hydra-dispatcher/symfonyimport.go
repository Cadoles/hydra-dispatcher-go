package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Cadoles/hydra-dispatcher-go/internal/config"
	"github.com/Cadoles/hydra-dispatcher-go/internal/symfonyimport"
)

// readSymfony reads the database of Symfony; the tests without Postgres
// replace it.
var readSymfony = symfonyimport.Read

// importSymfony imports the admin accounts and the API clients of the Symfony
// dispatcher, from store.symfony_import_dsn, after the seed and the account of
// -create-admin: what they wrote stays, the import keeps what the Go database
// holds. Once: the mark of its end in the Go database stops the next ones, so
// that an account deleted here does not come back while the database of
// Symfony stays. A database of Symfony absent, or without its tables, is
// written in the log and the bootstrap goes on: dropped after the window of
// the switch, or a new deployment. Any other error fails it, as an account or
// a client the rules of the Go refuse, nothing of the import written: a Job
// that passes has imported them all.
func importSymfony(ctx context.Context, cfg *config.Config, db configStore, logs loggers, dryRun bool) error {
	dsn := cfg.Store.SymfonyImportDSN
	if dsn == "" {
		return nil
	}
	at, err := db.SymfonyImported(ctx)
	if err != nil {
		return fmt.Errorf("the import of the Symfony dispatcher: %w", err)
	}
	if !at.IsZero() {
		logs.app.InfoContext(ctx, "symfony_import.done_before", "imported_at", at)
		return nil
	}
	rows, err := readSymfony(ctx, dsn)
	if errors.Is(err, symfonyimport.ErrAbsent) {
		logs.app.WarnContext(ctx, "symfony_import.absent", "err", err.Error(),
			"hint", "nothing imported; store.symfony_import_dsn can go once the database of Symfony is dropped")
		return nil
	}
	if err != nil {
		return fmt.Errorf("store.symfony_import_dsn: %w", err)
	}
	plan, err := symfonyimport.PlanImport(ctx, db, rows)
	if err != nil {
		return fmt.Errorf("the import of the Symfony dispatcher: %w", err)
	}
	for _, w := range plan.Warnings {
		logs.app.WarnContext(ctx, "symfony_import.warning", "warning", w)
	}
	if len(plan.Refused) > 0 {
		for _, r := range plan.Refused {
			fmt.Fprintln(os.Stderr, "refused:", r)
		}
		return fmt.Errorf("%w: the import of the Symfony dispatcher, nothing of it written; correct what is named in the admin of Symfony, or empty store.symfony_import_dsn", errFailed)
	}
	if dryRun {
		for _, e := range plan.Entries {
			fmt.Fprintln(out(), e.Line)
		}
		fmt.Fprintln(os.Stderr, "Import of the Symfony dispatcher: dry run, nothing written.")
		return nil
	}
	auditLog, drain, err := newAudit(cfg, os.Stderr, logs.app, func() {})
	if err != nil {
		return err
	}
	defer drain()
	// Each line printed once its write is done: a stop in the middle says
	// what was written, which the next bootstrap keeps (revue R38).
	err = plan.Apply(ctx, db, func(e symfonyimport.Entry, wrote bool) {
		fmt.Fprintln(out(), e.Line)
		if wrote {
			auditLog.CLIWrote(ctx, e.Resource, e.ID, "symfony import", e.Fields)
		}
	})
	if err != nil {
		return fmt.Errorf("the import of the Symfony dispatcher: %w", err)
	}
	if err := db.MarkSymfonyImported(ctx, len(plan.Users), len(plan.Clients)); err != nil {
		return fmt.Errorf("the import of the Symfony dispatcher, written but not marked done: %w", err)
	}
	logs.app.InfoContext(ctx, "symfony_import.done", "admin_users", len(plan.Users), "api_clients", len(plan.Clients))
	return nil
}
