# hydra-dispatcher-go

A login app for [Ory Hydra](https://github.com/ory/hydra) that chains other
login apps. The user picks a sign-in flow, for example a password followed by
a code sent by email, and the dispatcher runs each step through a real login
app.

To Hydra, the dispatcher is the login app. To the login apps, it is Hydra: it
serves them an emulation of Hydra's admin API, so an app written for Hydra
works behind it unchanged.

It is the Go rewrite of the Symfony dispatcher (`Cadoles/hydra-dispatcher`) and
keeps its contracts: the URLs Hydra calls, the emulated API, the format of
`dispatcher.yaml` and the admin API `/admin/v1`.

## Documentation

In French, in [`docs/`](docs):

- [overview.md](docs/overview.md): what the dispatcher does and how a
  sign-in goes through it, with a glossary;
- [deployment.md](docs/deployment.md): deploying, moving over from the Symfony
  dispatcher, upgrading;
- [configuration.md](docs/configuration.md): every key of `dispatcher.yaml`;
- [operations.md](docs/operations.md): probes, metrics, alerts, logs, error codes;
- [webhooks.md](docs/webhooks.md): the login and consent webhooks;
- [rotation.md](docs/rotation.md): rotating keys and certificates;
- [themes.md](docs/themes.md): customizing the pages.

## Running it

The image is `ghcr.io/cadoles/hydra-dispatcher-go`: Alpine, a non-root user,
a shell and jq for webhook scripts. The dispatcher needs Hydra 2.1 or 2.2 and
Postgres; with more than one instance, Redis or Dragonfly too, to share the
sign-ins in progress.

```
hydra-dispatcher migrate      apply the database migrations
hydra-dispatcher bootstrap    write the apps, flows and settings of the configuration file to the database
hydra-dispatcher serve        run the HTTP server
```

`migrate` and `bootstrap` run at each deployment, in a Kubernetes Job for
instance; `serve` can also run them at startup (`serve.migrate`,
`serve.bootstrap`). `hydra-dispatcher help` lists the other commands: admin
accounts, API clients, configuration diff, secrets, health check, theme check.

## Configuration

One YAML file, given by `-config` or `DISPATCHER_CONFIG`. Most of it describes
the infrastructure: Hydra, Postgres, Redis, secrets, networks. Its
`dispatcher:` block, the seed, holds the apps, flows and settings that
`bootstrap` writes to the database. From then on they are edited in the admin
UI or through the admin API, and every instance reloads them.

- Any infrastructure key can be set from the environment:
  `DISPATCHER_SERVER_BASE_URL`, `DISPATCHER_STORE_DSN`…
- Any secret can be read from a file: `cookie_key_file`, `dsn_file`…
- Values can reference environment variables: `${VAR}`, `${VAR:-default}`.
- Until 2.0, the Symfony dispatcher's variables (`DATABASE_URL`,
  `HYDRA_ADMIN_BASE_URL`…) are still read, with a warning.

Every key is described in [configuration.md](docs/configuration.md).

## Development

Go 1.26 or later.

```sh
go build ./...
go vet ./...
go tool staticcheck ./...
go tool govulncheck ./...
go test -race ./...
```

Integration tests, the full `hydra-dev` stack, the end-to-end run and the
release process are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Releases

A tag `vX.Y.Z` publishes the image to `ghcr.io/cadoles/hydra-dispatcher-go`,
tagged `X.Y.Z`, `X.Y` and `latest`. Releases up to 1.2.4 are on
`reg.cadoles.com/cadoles/hydra-dispatcher-go`.

The image and its SBOM are signed with cosign, without a transparency log.
Check them with the public key at the root of this repository:

```sh
cosign verify --key cosign.pub --insecure-ignore-tlog=true ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
cosign verify-attestation --key cosign.pub --insecure-ignore-tlog=true --type cyclonedx ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
```

## License

Copyright (C) 2026 Cadoles. hydra-dispatcher-go is free software, under the
GNU Affero General Public License version 3 or later
(`AGPL-3.0-or-later`): see [LICENSE](LICENSE).

`web/scalar` (Scalar's API reference) and `web/pico` (Pico CSS) are
third-party code under the MIT license, each with its notice.
