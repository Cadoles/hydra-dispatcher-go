package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Cadoles/hydra-dispatcher-go/internal/config"
	"github.com/Cadoles/hydra-dispatcher-go/internal/store"
	"github.com/Cadoles/hydra-dispatcher-go/internal/symfonyimport"
)

// errFailed is an import refused: its reasons printed, nothing written, exit 1.
var errFailed = errors.New("import refused, nothing written")

// accounts copies the admin accounts and the API clients of the database of
// Symfony into that of the Go, by its store (Q116): each refusal named before
// any write, an account or a client already there left as it is, a client
// whose secret is not a bcrypt hash left out (Q117). bootstrap does the same,
// once, with store.symfony_import_dsn; this command, by hand, at any time.
func accounts(ctx context.Context, args []string, stdout, stderr io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsnFile := fs.String("symfony-dsn-file", "", "the file of the DSN of Symfony's database (postgres://…): it holds a password")
	dsnStdin := fs.Bool("symfony-dsn-stdin", false, "read that DSN from the standard input")
	configPath := fs.String("config", os.Getenv("DISPATCHER_CONFIG"), "the configuration of the Go dispatcher, for its database (default: $DISPATCHER_CONFIG, else DISPATCHER_* variables only)")
	dryRun := fs.Bool("dry-run", false, "print what would be written, and write nothing")
	if err := parse(fs, args); err != nil {
		return err
	}
	dsn, err := readSecret("the DSN of Symfony's database", *dsnFile, *dsnStdin, stdin)
	if err != nil {
		return err
	}
	cfg, _, err := config.Load(*configPath, os.Environ())
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}

	rows, err := symfonyimport.Read(ctx, dsn)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, cfg.Store.DSN)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	plan, err := symfonyimport.PlanImport(ctx, db, rows)
	if err != nil {
		return err
	}
	for _, w := range plan.Warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	if len(plan.Refused) > 0 {
		for _, r := range plan.Refused {
			fmt.Fprintln(stderr, "refused:", r)
		}
		return errFailed
	}
	if *dryRun {
		for _, e := range plan.Entries {
			fmt.Fprintln(stdout, e.Line)
		}
		fmt.Fprintln(stderr, "Dry run: nothing written.")
		return nil
	}
	// Each line printed once its write is done: a stop in the middle, the
	// database out of reach, says what was written (revue R38).
	if err := plan.Apply(ctx, db, func(e symfonyimport.Entry, _ bool) { fmt.Fprintln(stdout, e.Line) }); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Written: %d admin accounts, %d API clients.\n", len(plan.Users), len(plan.Clients))
	return nil
}
