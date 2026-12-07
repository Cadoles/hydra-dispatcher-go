# Contributing

## Checks

Go 1.26 or later. The `toolchain` directive of `go.mod` picks the build
toolchain; the lint tools are `tool` dependencies of `go.mod`.

```sh
go build ./...
go vet ./...
go tool staticcheck ./...
go tool govulncheck ./...
go test -race ./...
docker build --build-arg VERSION=dev -t hydra-dispatcher-go .
```

The CI also vets and lints the integration tests, examples included. Run both
before committing:

```sh
go vet -tags integration ./...
go tool staticcheck -tags integration ./...
```

## Integration tests

They run under the `integration` tag, against throwaway containers on ports of
their own, never those of the `hydra-dev` stack. Without its variable, a
package fails under the tag rather than skip.

### Postgres

For the store, the admin API, the commands and the Symfony import. A Postgres
17 built with ICU, as the official images are, where the tests may create
databases:

```sh
docker run -d --rm --name dispatcher-pg -e POSTGRES_PASSWORD=dispatcher -p 127.0.0.1:55432:5432 postgres:17-alpine
DATABASE_URL='postgres://postgres:dispatcher@127.0.0.1:55432/postgres?sslmode=disable' \
  go test -race -tags integration ./internal/store/... ./internal/admin/... ./cmd/... ./tools/symfonyimport/...
```

### Redis and Dragonfly

The state store's contract runs against each server of `REDIS_URLS`: a Redis 7,
and a Dragonfly of the version `hydra-dev` runs. The CI has the Redis only.

```sh
docker run -d --rm --name dispatcher-redis -p 127.0.0.1:56379:6379 redis:7-alpine
docker run -d --rm --name dispatcher-dragonfly -p 127.0.0.1:56380:6379 ghcr.io/dragonflydb/dragonfly:v1.34.1 --proactor_threads=2
REDIS_URLS='redis://127.0.0.1:56379/0,redis://127.0.0.1:56380/0' \
  go test -race -tags integration ./internal/state/...
```

### Hydra

`internal/hydra` plays what a browser does to Hydra's logout, which no admin
answer shows: the verifier, the back-channel, the session cookie (the HLO lines
of the transitions table). The CI does not run it: its services can neither
take Hydra's command nor migrate first.

It needs a Hydra 2.1.2, 2.2.0 and 2.3.0 on Postgres:

- `HYDRA_URLS`: three instances with `urls.post_logout_redirect` and a short
  `id_token` lifetime;
- `HYDRA_SHORT_URLS`: three more with a short login and consent request
  lifetime, for HLO-10;
- each entry is `public|admin`, comma-separated;
- `HYDRA_CALLBACK_HOST`, optional: where Hydra reaches the test for the
  back-channel, the docker bridge by default.

```sh
docker run -d --rm --name hydra-pg -e POSTGRES_PASSWORD=hydra postgres:17-alpine
until docker exec hydra-pg pg_isready -U postgres -h 127.0.0.1; do sleep 1; done
PG=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' hydra-pg)
port=56444
for v in 2.1.2 2.2.0 2.3.0; do
  for ttl in TTL_ID_TOKEN=3s TTL_LOGIN_CONSENT_REQUEST=5s; do
    db=h$(echo $v | tr -d .)$port
    docker exec hydra-pg psql -U postgres -c "create database $db"
    dsn="postgres://postgres:hydra@$PG:5432/$db?sslmode=disable"
    docker run --rm -e DSN="$dsn" oryd/hydra:v$v migrate sql -e --yes
    docker run -d --rm --name hydra-$db -p 127.0.0.1:$port:4444 -p 127.0.0.1:$((port+1)):4445 -e DSN="$dsn" \
      -e SECRETS_SYSTEM=youReallyNeedToChangeThis -e URLS_SELF_ISSUER=http://127.0.0.1:$port \
      -e URLS_LOGIN=http://login.test/login -e URLS_CONSENT=http://login.test/consent -e URLS_LOGOUT=http://login.test/logout \
      -e URLS_POST_LOGOUT_REDIRECT=http://post.test/default -e $ttl oryd/hydra:v$v serve all --dev
    port=$((port+2))
  done
done
for admin in 56445 56447 56449 56451 56453 56455; do
  until curl -sf http://127.0.0.1:$admin/health/ready; do sleep 1; done
done
HYDRA_URLS='http://127.0.0.1:56444|http://127.0.0.1:56445,http://127.0.0.1:56448|http://127.0.0.1:56449,http://127.0.0.1:56452|http://127.0.0.1:56453' \
HYDRA_SHORT_URLS='http://127.0.0.1:56446|http://127.0.0.1:56447,http://127.0.0.1:56450|http://127.0.0.1:56451,http://127.0.0.1:56454|http://127.0.0.1:56455' \
  go test -race -tags integration ./internal/hydra/...
```

## Golden files

`-update` rewrites them; review the diff before committing.

- The emulated API (`internal/hydra/testdata/emulated`):
  `go test ./internal/hydra -args -update`
- The pages of the embedded theme, in each locale
  (`internal/front/testdata/pages`): `go test ./internal/front -args -update`

## The full stack

The sibling repository `hydra-dev` runs Hydra, the login apps, Postgres and
Redis. `make up-go` there serves this dispatcher, built from this checkout, on
Hydra 2.1; `make up-go-hydra22` on Hydra 2.2.

## End-to-end run

`examples/hydra-dev/e2e` drives a browser and an OAuth2 client through the real
login apps of `hydra-dev`, and checks the claims of the final `id_token`: first
and second logins, skip, consent, logout, the pre-check of a step. Start
`make up-go` in `hydra-dev`, whose README sets up the `*.hydra.test` names,
then:

```sh
go run ./examples/hydra-dev/e2e                   # the default scenarios
go run ./examples/hydra-dev/e2e -h                # flags and scenarios
go run ./examples/hydra-dev/e2e -v second-login   # one scenario, verbose
```

- `-webhook http://10.0.6.1:<port>`, on a stack started with
  `HYDRA_DEV_WEBHOOK` at the same URL, sends every scenario through a receiver
  that checks the signature. The `webhook-*` scenarios need it.
- `-back-channel http://10.0.6.1:<port>` adds a check to the stopped-chain
  scenario: a client registered for the run receives Hydra's back-channel
  logout on that port.
- `-cookie-key` is the dispatcher's `secrets.cookie_key`, to read the logout
  cookie; `hydra-dev`'s by default.

## Fixture tools

- `tools/recorder` is a recording reverse proxy. In `hydra-dev`, `make capture`
  puts it in front of the Symfony dispatcher and between that dispatcher and
  Hydra; `make capture-go` does the same for this one. The exchanges land in
  `testdata/capture/` (not committed). `tools/scenarios`, or the e2e's `-into`,
  sorts them by scenario into `testdata/protocol/`; the e2e's `-symfony` drives
  the Symfony pages.
- `tools/flowfixtures` records Hydra 2.2's login and consent challenges, with
  the matching admin API answers, for `internal/hydra/flowcodec`. Against
  `make up-hydra22`:
  `go run ./tools/flowfixtures -client <client_id> -out internal/hydra/flowcodec/testdata/hydra-v2.2.0`.
  With `-errors`, it records Hydra's answers to unknown, handled, refused and
  expired requests, of any version (`internal/hydra/testdata/errors`); add
  `-secret` and `-post-logout` for the logout's. The full command is at the top
  of `tools/flowfixtures/main.go`.

## Releases

A tag `v*` runs `.github/workflows/release.yaml`:

1. the image is pushed by its digest to `ghcr.io/cadoles/hydra-dispatcher-go`;
2. its CycloneDX SBOM (syft) is attested, and both are signed with cosign, then
   verified;
3. only then does the digest get its tags (`X.Y.Z`, `X.Y`, `latest`): a failed
   signature leaves no tag on an unsigned image;
4. the GitHub release gets the changelog and the SBOM.

The workflow pushes with its own token (`packages: write`), which links the
package to this repository on its first push. It signs with two repository
secrets, `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`, made by
`cosign generate-key-pair` along with `cosign.pub`. Without `cosign.pub`, it
stops before building.

Signatures and attestations use cosign 2's format, under the tags
`sha256-<digest>.sig` and `.att`. cosign 3's bundles need the OCI 1.1 referrers
API, which the Harbor of reg.cadoles.com refused and ghcr.io does not have.
Nothing goes to Sigstore's public services.

### Dependencies

Renovate (`renovate.json`) groups minor and patch updates once a week and
merges them when the CI passes. A major version, `ory/hydra-client-go` and
BuildKit each get a pull request of their own. Actions and images are pinned by
digest. The scheduled run is the platform's.

- The image's packages come with the digest of its Alpine base, and each build
  runs `apk upgrade` for the fixes published since. apk and OpenSSL are then
  removed, and the image is flattened into one layer.
- cosign and Trivy in the workflows are updated by hand, checksums included;
  Renovate opens a pull request that names them.
- Scalar (`web/scalar`) and Pico CSS (`web/pico`) are fetched by their
  `fetch.sh`, which checks the npm integrity and the file's sha256. Before
  merging a new version, open the page in a browser and look for CSP
  violations; the steps are at the top of each script.

### Vulnerability scans

govulncheck reads the Go vulnerability database and knows whether the code
calls a vulnerable function. The CI also scans the built image with Trivy, the
scanner Harbor ran on the published images: a vulnerability that has a fix,
MEDIUM or above, in a Go module or an Alpine package, fails the build. GitHub's
advisories may reach Trivy before Go's database does (go-jose's CVEs at 1.0.0).
