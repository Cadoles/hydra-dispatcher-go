-- The import of the admin accounts and the API clients of the Symfony
-- dispatcher, which bootstrap runs with store.symfony_import_dsn: one row at
-- most, written once it is done. bootstrap never imports again past it, so
-- that an account deleted here does not come back at the next deployment,
-- while the database of Symfony stays. An addition only (rule of the
-- migrations).

-- +goose Up
CREATE TABLE symfony_import (
  id          SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  admin_users INTEGER NOT NULL,
  api_clients INTEGER NOT NULL
);

-- +goose Down
DROP TABLE symfony_import;
