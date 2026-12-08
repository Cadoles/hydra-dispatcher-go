# Configuring the dispatcher

The configuration fits in one YAML file, `dispatcher.yaml`: first the **infrastructure** (where to listen, where Hydra is, the database, the keys…), then, under `dispatcher:`, the **seed**: the apps, flows, settings and API clients that `bootstrap` writes to the database. The infrastructure is read again at each start; the seed only counts at `bootstrap`, the admin then editing the database. This document is its reference; `deployment.md` says when to run what.

## How it is read

- **The file**: `-config <file>`, or the variable `DISPATCHER_CONFIG`. Without a file, only the `DISPATCHER_*` variables.
- **`${VAR}`** in a value is replaced by the environment variable, empty if it does not exist; `${VAR:-default}` takes the default when the variable is absent or empty. `$${` writes a literal `${`; any other form is an error. A forgotten variable therefore leaves the key empty: refused if the key is required, accepted otherwise.
- **`DISPATCHER_<SECTION>_<KEY>`** replaces an infrastructure key, and wins over the file: `DISPATCHER_SERVER_BASE_URL`, `DISPATCHER_OBSERVABILITY_METRICS_LISTEN`. A list is written comma-separated, as it can be in the file. Neither the seed nor `ui.csp_extra` can be set this way.
- **Durations** are written as in Go (`30m`, `1h30m`, `90s`) or in whole seconds (`900`).
- **Secrets** can be given by a file: the key followed by `_file` (`cookie_key_file: /run/secrets/cookie_key`), never both. This is better than an environment variable, which any program of the same user reads in `/proc`. The dispatcher warns about it at startup when a webhook is a local program, naming the secrets that came from the environment.
- **At startup**, an error stops the dispatcher with the path of the faulty key; what is accepted but doubtful is written to the log (`config.warning`).

## What has no default

| Key | What it says |
| --- | --- |
| `server.base_url` | the dispatcher's public URL, path included (`https://example.org/auth/dispatcher`); the dispatcher serves at the root, the reverse proxy removes this path |
| `server.trusted_proxies` | the addresses of the reverse proxies in front of it, `[]` if browsers connect directly |
| `hydra.admin_url` | Hydra's admin API (`http://hydra:4445`) |
| `security.emulated_api_authorized_hosts` | the networks the login apps call the emulated API from |
| `store.dsn` | the Postgres database (`postgres://user:password@host:5432/database`) |
| `secrets.cookie_key`, `secrets.challenge_key` | two 32-byte keys |
| `state.redis_dsn` | the Redis of the sign-ins in progress; required as soon as `server.replicas_hint` is above 1 |

A minimal example:

```yaml
server:
  base_url: https://example.org/auth/dispatcher   # the Ingress removes /auth/dispatcher
  cookie_path: /auth/dispatcher
  trusted_proxies: [10.0.0.10/32]   # the Ingress only, not the whole pod network
  replicas_hint: 2                  # more than one instance: Redis required
  drain_delay: 5s                   # under Kubernetes
hydra:
  admin_url: http://hydra:4445
  version: "2.1"
security:
  emulated_api_authorized_hosts: [10.0.1.0/24]   # the login apps' network
secrets:
  cookie_key: "${DISPATCHER_COOKIE_KEY}"
  challenge_key: "${DISPATCHER_CHALLENGE_KEY}"
  encryption_key: "${DISPATCHER_ENCRYPTION_KEY}"
state:
  redis_dsn: redis://redis:6379/0
  key_prefix: "dispatcher-go:"
store:
  dsn: "${DATABASE_URL}"

dispatcher:
  apps:
    - id: sql
      login_url: https://example.org/auth/sql/login
      consent_url: https://example.org/auth/sql/consent
      logout_url: https://example.org/auth/sql/logout
      method: pwd
      allowed_sources: [10.0.1.20/32]   # this app's address
  flows:
    - id: password
      title: { fr: Mot de passe, en: Password }
      description: { fr: Connexion par mot de passe, en: Sign in with a password }
      steps:
        - { id: sql, order: 0 }
```

## Infrastructure

### `server`

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `:8080` | the listen address |
| `base_url` | required | the public URL; links and redirects start from it, and so do the requests the API documentation tries (`/admin/v1/docs`). Its path is a prefix the reverse proxy removes before the dispatcher, which serves at the root: a proxy that leaves it makes every page answer 404 (`deployment.md`, the Ingress of the example) |
| `trusted_proxies` | required | the proxies whose `X-Forwarded-For` the dispatcher believes; a browser's address is used by the audit, the allowlists and the failure limit |
| `cookie_path` | `/` | the path of the dispatcher's cookies; under `/`, over HTTPS, they take the `__Host-` prefix |
| `replicas_hint` | | above 1, the in-memory store is refused |
| `drain_delay` | | at shutdown, how long `/ready` answers 503 while still serving, so that the orchestrator removes the instance (a few seconds) |

### `hydra`

| Key | Default | Meaning |
| --- | --- | --- |
| `admin_url` | required | the admin API; over `http://`, a warning (see `tls.allow_http`) |
| `version` | `2.2` | `2.1`, `2.2` or `2.3`: the shape of the challenges to decrypt. **Set it to the real version** |
| `system_secrets`, `system_secrets_file` | | Hydra's `secrets.system`, in its order: the dispatcher decrypts the challenges itself (Hydra 2.2 and later); without them, it validates them through the admin API. The file: one secret per line |
| `timeout` | `5s` | the duration of a call to Hydra |
| `login_consent_ttl` | `30m` | the lifetime of a Hydra request (its `ttl.login_consent_request`) |
| `max_in_flight` | `512` | concurrent calls to Hydra; beyond that, a "try again" page |

### `security`

| Key | Default | Meaning |
| --- | --- | --- |
| `admin_authorized_hosts` | the private networks | where the admin (screens and API) can be reached from |
| `emulated_api_authorized_hosts` | required | where the login apps call the emulated API from; each app can narrow it (`allowed_sources`) |
| `metrics_authorized_hosts` | the admin's | where `/metrics` can be reached from |
| `failure_rate_limit` | `max: 20`, `per: 1m`, `block: 5m` | failures (invalid challenge, CSRF…) per address before a block |

An allowlist that covers the whole Internet (`0.0.0.0/0`) is warned about at startup.

### `secrets`

All 32-byte keys (64 hexadecimal characters, or base64), each of which can be given by a file (`_file`). The keys that decrypt or verify have **previous** keys, to rotate them without an outage: the active one signs or encrypts, the previous ones only read (`rotation.md`).

| Key | Used to |
| --- | --- |
| `cookie_key`, `cookie_keys_previous` | seal the cookies: the skip memory, the device, the admin session |
| `challenge_key`, `challenge_keys_previous` | sign the challenges the dispatcher issues to the apps, and the skip marker |
| `encryption_key`, `encryption_keys_previous` | encrypt the configuration's secret values in the database (the secret of the admin's SSO, the pre-check keys); `secrets status` and `secrets rekey` manage them |
| `webhook_signing_key` | sign the calls to the webhooks; required with a webhook |
| `audit_key` | pseudonymize the subjects in the audit log; without it, a key derived from `challenge_key`, whose rotation then changes the pseudonyms |

### `tls`

| Key | Default | Meaning |
| --- | --- | --- |
| `min_version` | `1.2` | `1.2` or `1.3`, towards Hydra and the webhooks |
| `ca_file` | | the authorities for Hydra, instead of the system's |
| `allow_http` | false | accept `http://` targets: without it, an `http://` webhook or pre-check is refused, an `http://` Hydra admin is warned about at startup, and an `http://` redirect URI of a Hydra client is flagged in the clients screen. Keep it for development, or for an internal network you accept |
| `pinned_spki_sha256` | | not supported yet: any value stops the startup |
| `hsts_include_subdomains` | false | `includeSubDomains` in the HSTS header |

### `state`

| Key | Default | Meaning |
| --- | --- | --- |
| `redis_dsn`, `redis_dsn_file` | | `redis://`, `rediss://` or `unix://`; empty, memory (a single instance). URL parameters set the timeouts (`dial_timeout`, `read_timeout`, `write_timeout`, `max_retries`); otherwise 1 s and two attempts |
| `key_prefix` | | the key prefix: set it when the Redis is shared |
| `redis_pool_size` | 10 per CPU | the pool size |

### `store`

| Key | Default | Meaning |
| --- | --- | --- |
| `backend` | `postgres` | the only one possible |
| `dsn`, `dsn_file` | required | the database; the parameters specific to Doctrine (a Symfony `DATABASE_URL`) are removed, with a warning |
| `symfony_import_dsn`, `symfony_import_dsn_file` | | the Symfony dispatcher's database, from which `bootstrap` imports the admin accounts and the API clients, once (`deployment.md`, "Importing from the Symfony dispatcher"); empty, no import. Doctrine's parameters are removed the same way |

### `admin`

| Key | Default | Meaning |
| --- | --- | --- |
| `ui.enabled` | true | the screens, under `/admin` |
| `ui.password_login` | true | sign-in by password; false, the identity provider only (the `admin_oidc.*` settings) |
| `api.enabled` | true | the API, under `/admin/v1`; served only with `api.private_key` |
| `api.private_key`, `api.private_key_file` | | the key that signs the tokens: a PEM, or its base64 like the Symfony `OAUTH2_PRIVATE_KEY`; EC P-256, or RSA of at least 2048 bits |
| `api.public_key`, `api.public_keys_previous` | | the public key, and those from before a rotation, which verify the tokens still valid |
| `api.token_ttl` | `15m` | a token's lifetime, in whole seconds |
| `api.rate_limit_per_minute` | `100` | per address |
| `session.idle_timeout`, `session.max_age` | `30m`, `8h` | the session of the screens |
| `session.reauth_window` | `5m` | beyond it, a sensitive action (an account, a role, a password, a secret, a deletion) asks for the password again |
| `hydra_clients.enabled` | true | the screens of Hydra's clients (the admin API has none) |
| `hydra_clients.read_only` | false | these screens read-only, for the `admin` role too: the list and each client can be read, with no creation, modification, secret rotation or deletion |
| `client_secret_max_age` | `8760h` | the age beyond which a Hydra client's secret is flagged in the clients screen |

### `ui`

| Key | Default | Meaning |
| --- | --- | --- |
| `theme_dir` | | a theme, which overrides the templates, the CSS, the images and the translations file by file (`themes.md`) |
| `reload` | false | reload the theme when a file changes; for writing a theme |
| `remember_last_flow` | true | preselect the last flow chosen in this browser |
| `csp_extra` | | extra sources per directive of the pages' CSP (`script-src`, `connect-src`, `img-src`…), for a theme that loads an external service |

### `emulated_api`, `consent`, `logout`, `webhooks`

| Key | Default | Meaning |
| --- | --- | --- |
| `emulated_api.legacy_v1_paths` | true | serve the Symfony v1 paths, until version 2.0 |
| `consent.claims_filter` | `permissive` | `strict`: a client receives only the claims of the scopes it obtains, according to the scope catalogue |
| `consent.show_values` | false | show the claims' values on the consent screen |
| `logout.propagate_without_record` | `all` | without a record of the apps a session used, log out all those that have a `logout_url` (`all`), or none (`none`) |
| `webhooks.process_timeout` | `5s` | the duration of a call |
| `webhooks.max_processes` | `32` | concurrent calls |
| `webhooks.ca_file` | | the authorities of the webhooks and of the pre-check apps |

### `observability`

| Key | Default | Meaning |
| --- | --- | --- |
| `log_level` | `info` | `debug`, `info`, `warn`, `error`; debug can also be turned on for a while, live (`operations.md`) |
| `log_format` | `json` | `json` or `text` |
| `access_log_sample` | `1` | the share of requests in the access log |
| `log_ip` | `truncated` | addresses in the logs: `truncated`, `full` or `none` |
| `debug_max_duration` | `1h` | the longest live debug window |
| `metrics.listen` | | a separate port for `/metrics` (`:9142`); empty, on the service port |
| `metrics.max_label_values` | `200` | the distinct values of a label before `other` |
| `audit.output` | `stdout` | `stdout`, `syslog` or `file:<path>` |
| `audit.pseudonymize_subject` | true | subjects pseudonymized in the audit log |
| `sentry.dsn`, `.environment`, `.release` | | Sentry; the binary's version by default |
| `sentry.sample_rate`, `.traces_sample_rate`, `.max_events_per_minute` | `1`, `0`, `60` | |
| `tracing.enabled`, `.endpoint`, `.protocol`, `.sampler_ratio` | false, , `grpc`, `0.01` | OpenTelemetry; `grpc` or `http/protobuf` |

### `serve`, `remember`

| Key | Default | Meaning |
| --- | --- | --- |
| `serve.migrate` | false | migrate at startup, for development |
| `serve.bootstrap` | `off` | `missing` (`bootstrap`) or `force` (`bootstrap -force`) at startup, for development |
| `remember.backend` | `cookie` | the skip memory; the only one possible |

## The seed

Under `dispatcher:`. `bootstrap` writes it to the database:

- **without `-force`**, it creates what is missing and leaves what exists;
- **with `-force`**, it also rewrites what exists to match the seed.

`bootstrap` never deletes: an app, a flow or a client present in the database and absent from the seed stays. Under `-force`, an app whose seed does not name `receive_claims`, or `skip_check_url`, keeps what the database holds for that key (the pre-check key included); `~` empties it. A seed that names `skip_check_url` without its key keeps the database's key, and is refused if there is none. In a terminal, `-force` shows what it is about to change and asks for confirmation, unless `-yes`. The changes are written to standard output, the log to standard error.

`bootstrap -dry-run` says what it would do. `config dump` renders the database in this format, without the secrets; `config diff` says what `bootstrap -force` would change.

### Apps (`apps`)

| Key | Meaning |
| --- | --- |
| `id` | the identifier |
| `login_url`, `consent_url` | where the dispatcher sends the browser for the step's login and consent |
| `logout_url` | where it sends the browser at logout; without it, the app is not notified |
| `method` | the `amr` value the app brings (`pwd`, `otp`, `oidc`…) |
| `auth_mode` | how the app is recognized on the emulated API: `network`, by its addresses (the default). `mtls`, by its client certificate, is accepted but not served yet: the dispatcher does not serve TLS, and refuses every call from such an app (a warning says so at startup) |
| `allowed_sources` | in `network` mode, the app's addresses; empty, those of `security.emulated_api_authorized_hosts` |
| `client_cert_fingerprint` | in `mtls` mode, the SHA-256 fingerprint of its certificate |
| `receive_claims` | the previous steps' claims the app receives; without the key, all of them for a new app; `[]`, none; `~`, all (on an app that had a list, with the warning `bootstrap.claims_widened`) |
| `skip_check_url`, `skip_check_key` (or `skip_check_key_file`), `skip_check_signals` | the pre-check: the app's URL, its 32-byte key (encrypted in the database, absent from `config dump`), the browser signals it receives (`ip` or `full_ip`, `user_agent`, `client_hints`, `accept_language`, `device_age`) |

### Flows (`flows`)

| Key | Meaning |
| --- | --- |
| `id` | the identifier |
| `enabled` | true by default; false, the flow is not offered |
| `title`, `description`, `icon_url` | per language (`{ fr: …, en: … }`); a relative icon is looked up in the theme |
| `acr` | the acr sent to Hydra at the end; a client that sends `acr_values` is offered only the flows whose acr is among them, if there are any (none: all remain offered, or the login is rejected under `acr_values_mode: require`). To impose a flow, the client puts `urn:hydra-dispatcher:preferred-app:<flow id>` in its `acr_values` |
| `steps` | the steps, each `{ id: <app>, order: <position> }`, and optionally `subject_check` (`none` by default, `equal`, or `claim:<name>`) and `skip_check: true` (never on the first step) |
| `skip_check_allowed_acr` | the `acr_values` under which a step can be skipped, when the client asks for the acr the flow will send: its own, or failing that the number of steps capped at 2 (a skipped step counts). `acr_values` the flow will not send, offered to every flow for lack of one that declares them, do not prevent the skip |

### Settings

At the root of `dispatcher:`.

| Key | Default | Meaning |
| --- | --- | --- |
| `app_auto_select` | false | a single possible flow: picked automatically, without the page |
| `consent_auto_accept` | false | accept the consent without a screen |
| `aggregate_amr_from_login_request` | false | the amr made of the `amr` the apps send back, rather than of their methods |
| `challenge_ttl` | `1h` | the lifetime of a sign-in in progress |
| `remember`, `login_remember_for` (or `session_ttl`) | true, `24h` | the session Hydra keeps after a sign-in |
| `consent_remember_for` | one month | how long Hydra remembers a consent |
| `login_accept_webhook_url`, `consent_accept_webhook_url` | | the webhooks; a URL, or a local program: a shell or jq script, both available in the image (`webhooks.md`) |
| `supported_locales`, `default_locale`, `fallback_locale` | `[fr, en]`, `fr`, `en` | the languages of the pages |
| `skip_scopes` | `equal` | the scopes a client asks for, compared with those of the kept sign-in to reuse the session (`skip`): `equal`, the same ones; `subset`, some of them; `any`, whatever they are, as the Symfony dispatcher did. The reused session serves the claims of the kept sign-in, narrowed to the requested scopes with `consent.claims_filter: strict`. With apps that filter their claims by scope, `subset` under `strict` is the safe choice: under `any`, a client that asks for more scopes than the kept sign-in receives only the claims that sign-in holds, as long as the cookie lives. `any` suits apps that return all their claims whatever the scopes, such as hydra-sql with `FILTER_CLAIMS_BY_SCOPE=false`, or hydra-oidc |
| `acr_values_mode` | `prefer` | what `acr_values` that no flow declares do: `prefer`, every flow remains offered; `require`, the login is rejected. The preferred-flow prefix is not one of them |
| `admin_oidc.*` | | sign-in to the screens through an OpenID Connect provider: `enabled`, `issuer`, `client_id`, `client_secret`, `scopes`, `username_claim`, `required_acr`, `auto_create`, and, for a provider without discovery, `authorization_endpoint`, `token_endpoint`, `jwks_uri`. These are dotted keys, at the root of `dispatcher:` (`admin_oidc.enabled: true`), not a nested `admin_oidc:` block, which is refused as an unknown key |

A setting removed from the seed keeps its value in the database; `~` resets it to its default.

### API clients (`oauth2_clients`) and scopes (`scopes`)

- `oauth2_clients`: `{ id, secret (or secret_file), scopes }`, the clients of `/admin/v1`; their scopes among `admin:apps`, `admin:flows`, `admin:settings`, `admin:clients`, `admin:scopes`, `admin:read`, `admin:debug`; without the key, `admin:flows` only, as in the Symfony dispatcher.
- `scopes`: the catalogue of business scopes, `{ name, label, claims: [{ claim, label }] }`, which says which claims each scope covers and how the consent screen names them.

## The Symfony dispatcher's variables

Until version 2.0, a Symfony variable left in the environment is read as a fallback, with a warning that names the key to set, when neither the file nor a `DISPATCHER_*` variable sets the key. A variable the file references with `${VAR}` belongs to the file. A Symfony variable that a set key makes useless is warned about too.

| Symfony variable | Key |
| --- | --- |
| `BASE_URL` (or `BASE_PATH` and `SERVER_NAME`) | `server.base_url`: an absolute `BASE_URL`; else an absolute `BASE_PATH`; else `SERVER_NAME`, a single `http(s)://` address, followed by the path `BASE_PATH` |
| `COOKIE_PATH` | `server.cookie_path` |
| `TRUSTED_PROXIES` | `server.trusted_proxies` (`REMOTE_ADDR` is dropped, and refused alone; `PRIVATE_SUBNETS` stands for the private networks) |
| `HYDRA_ADMIN_BASE_URL` | `hydra.admin_url` |
| `HYDRA_HTTP_MAX_DURATION` | `hydra.timeout`, in seconds |
| `HYDRA_ADMIN_AUTHORIZED_HOSTS` | `security.admin_authorized_hosts` (not the emulated API, to declare separately) |
| `REDIS_DSN` | `state.redis_dsn` (its Symfony-specific options are refused) |
| `DATABASE_URL` | `store.dsn` |
| `OAUTH2_PRIVATE_KEY`, `OAUTH2_PUBLIC_KEY`, `OAUTH2_TOKEN_TTL` | `admin.api.private_key`, `.public_key`, `.token_ttl` |
| `ADMIN_UI_ENABLED` | `admin.ui.enabled` |
| `WEBHOOK_PROCESS_TIMEOUT` | `webhooks.process_timeout`, in seconds |
| `SENTRY_DSN`, `SENTRY_ENVIRONMENT`, `SENTRY_RELEASE` | `observability.sentry.*` (`sample_rate` is 1 by default, where Symfony sent 0.25 of the errors) |

No equivalent: `OAUTH2_ADMIN_CLIENT_ID` and `OAUTH2_ADMIN_CLIENT_SECRET` (there is no implicit API client any more: declare it in `oauth2_clients`), `DEFAULT_LOCALE` and `APP_LOCALES` (the settings `default_locale` and `supported_locales`). The variables of PHP, FrankenPHP or Caddy mean nothing here, and are warned about once.
