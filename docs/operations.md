# Operating the dispatcher

This document is for whoever runs the dispatcher: what it shows of itself (probes, metrics, logs, errors, traces), the alerts to set up, how to open a live debug window, and what to do about each error code. It assumes `overview.md` and `deployment.md` have been read. Key rotation has its own document, `rotation.md`.

## Probes

- **`/health`**: the process answers. It is the liveness probe. The command `hydra-dispatcher healthcheck` queries it, for a container's `HEALTHCHECK`. It finds the port in the file of `DISPATCHER_CONFIG` (`server.listen`): in a container, give the file through this variable rather than through `-config`.
- **`/ready`**: 200 as soon as the instance serves, 503 only while it stops (`server.drain_delay`).
  - Its answer gives the state of Hydra, the database and Redis, checked within 2 s at most. The log says it too, at each change, and so does the metric `hydra_dispatcher_ready_check_up{check}`.
  - These checks do not change the status code of `/ready`: a dependency shared by every instance would otherwise take them all out at once, whereas an instance that stays up shows the user a clear error page (E1004 for Hydra).
  - The probe's timeout must be over 2 s.

## Metrics

`/metrics`, in Prometheus format (OpenMetrics on request), on the service port or on a separate port (`observability.metrics.listen`), reachable from `security.metrics_authorized_hosts`. The values are the instance's, in memory: a scrape touches neither Redis nor the database. All of them start with `hydra_dispatcher_`.

| Metric | Labels | What it counts |
| --- | --- | --- |
| **Sign-ins** | | |
| `login_requests_total` | `flow`, `outcome` | logins: `displayed` (the choice page), `accepted`, `invalid_challenge`, `session_missing`. A missing or expired session has no flow any more: it counts under `flow="none"` |
| `consent_requests_total` | `flow`, `outcome` | consents: `displayed`, `accepted`, `skip_accepted` (accepted by the skip, without a screen), `rejected`, `invalid_challenge`, `session_missing` |
| `flow_starts_total` | `flow`, `trigger` | flows started: from the choice page, or automatically |
| `auth_duration_seconds` | `outcome` | from the start of a flow to the login accept at Hydra |
| `skip_total` | `kind`, `result` | Hydra's skips, honoured or not |
| `step_requests_total` | `app`, `kind`, `outcome` | the login apps' traffic on the emulated API |
| `step_skips_total` | `app`, `result` | the pre-checks of a step |
| `logout_propagations_total` | `app`, `result` | logout propagated to the apps |
| `consent_resubmits_total` | `result` | returns to a consent already finished |
| **Hydra** | | |
| `hydra_requests_total` | `operation`, `status_class` | calls to Hydra's admin API: `2xx`, `4xx`, `5xx`, `error` (a network error), `canceled` (the user's request abandoned) |
| `hydra_request_duration_seconds` | `operation` | their latency |
| `hydra_errors_total` | `operation`, `flow` | the calls that made a page fail |
| `hydra_rejected_total` | `reason` | the calls refused by back-pressure (`hydra.max_in_flight`) or out of time |
| `hydra_in_flight` | | the calls in progress |
| `challenge_validations_total` | `mode`, `result` | Hydra's challenges read: `decrypt` (decrypted) or `fallback` (through the admin API); `ok`, `expired`, `invalid`, `decrypt_error` |
| **The state store, the configuration, the webhooks** | | |
| `state_operation_duration_seconds`, `state_errors_total` | `op` | Redis: latency, errors |
| `state_conflicts_total` | | conditional writes replayed |
| `acr_values_unmet_total` | | sign-ins for which no flow declares the requested `acr_values`, every flow offered (`acr_values_mode: prefer`); the log line `flow.acr_values_unmet` says which ones, and the client |
| `config_last_refresh_timestamp_seconds`, `config_refresh_errors_total` | | the last successful reload of the configuration (every 60 s), the failures |
| `encrypted_values` | `kid` | the encrypted values in the database, per key: tells when nothing is left under an old key (`rotation.md`) |
| `webhook_duration_seconds` | `kind`, `outcome` | the webhooks: latency, `ok` or `error` |
| **HTTP, security, the instance** | | |
| `http_requests_total` | `route`, `method`, `status_class` | traffic per route |
| `http_request_duration_seconds` | `route` | latency per route |
| `http_requests_in_flight` | | requests in progress |
| `ip_filter_rejections_total` | `surface` | allowlist refusals |
| `failure_rate_limited_total` | `surface` | refusals by the failure limit |
| `admin_rate_limited_total` | | refusals by the admin API's limit |
| `audit_dropped_total` | | audit log lines lost |
| `ready_check_up` | `check` | 1 if the dependency answers (`hydra`, `database`, `state`) |
| `build_info` | `version`… | the deployed version |

A label that would exceed `observability.metrics.max_label_values` distinct values (200) takes the value `other`, to bound the cardinality.

## Alerts

The repository ships Prometheus alerting rules, `deploy/prometheus/alerts.yaml`, checked by `promtool check rules`, and their tests, `promtool test rules deploy/prometheus/alerts_test.yaml`. Their thresholds are proposals, to tune from the load measured on the bench.

| Alert | When | What to do |
| --- | --- | --- |
| `HydraDispatcherHydraErrors` | over 5 % of calls to Hydra failing, 5 min | users see E1004. Look at Hydra, its admin API, its database |
| `HydraDispatcherHydraSaturated` | calls to Hydra refused, 5 min | Hydra answers too slowly for the load: look at it, and only then raise `hydra.max_in_flight` or `hydra.timeout` |
| `HydraDispatcherSlow` | p99 of the pages and the emulated API above 500 ms, 10 min | look for the slow dependency: `hydra_request_duration_seconds`, `state_operation_duration_seconds`, `webhook_duration_seconds` |
| `HydraDispatcherDependencyDown` | `ready_check_up` at 0, 5 min | the named dependency does not answer |
| `HydraDispatcherStateErrors` | Redis in error, 5 min | sign-ins in progress fail (E1000). Look at Redis, `state.redis_dsn` |
| `HydraDispatcherStateConflicts` | more than one replayed write per second, 10 min | many concurrent requests on the same flows (double submissions, reloads); a lasting excess ends in E1007 |
| `HydraDispatcherDecryptErrors` | challenges that cannot be decrypted | `hydra.system_secrets` or `hydra.version` no longer follow Hydra (`rotation.md`). Nothing breaks: these challenges go through Hydra's admin API |
| `HydraDispatcherConfigStale` | an instance has not reloaded its configuration for 5 min | the database no longer answers it: the admin's changes do not reach it |
| `HydraDispatcherFlowAbandons` | over 10 % of a flow's logins come back to a finished flow, 15 min (excluding `flow="none"`) | a login app of the flow sends its users back wrongly, or they go back |
| `HydraDispatcherSessionsLost` | over 10 % of logins, all flows together, lose their session, 15 min | users see E1002: their request expired at Hydra before they came back (its `ttl.login_consent_request`), or a login app sends them back wrongly. An exceeded `challenge_ttl`, on the other hand, sends the user back to the client without E1002 |
| `HydraDispatcherWebhookErrors` | a webhook fails, 5 min | users see E1006: look at the receiver |
| `HydraDispatcherAuditDropped` | audit lines lost | the audit output blocks or fails (`observability.audit.output`) |

The Grafana dashboard will come with the bench's load measurement. It will follow the journey: traffic and outcomes per flow, authentication duration, Hydra, Redis, webhooks, instance health.

## Logs

Three logs as JSON lines, on standard output, told apart by `log_type`. Each line of a request carries its `trace_id`.

- **`app`**, the service: startup, configuration, errors, warnings (`config.warning`). Its level is `observability.log_level` (`info` by default).
- **`access`**, one line per request, except the probes and `/metrics`. Its share is set by `observability.access_log_sample`.
- **`audit`**, for a SIEM:
  - what it records: successful or failed authentications, skips, a subject that changes between two steps, logouts, address refusals, changes to the configuration and to the admin accounts;
  - addresses are complete there;
  - subjects are pseudonymized by an HMAC (`secrets.audit_key`), unless `observability.audit.pseudonymize_subject: false`;
  - its output: `stdout`, `file:<path>` or `syslog` (`observability.audit.output`);
  - an output that blocks loses lines rather than holding up the requests: `audit_dropped_total` counts them.

No log contains a secret, a token, a cookie, a whole challenge or a claim value. Addresses in the `app` and `access` logs are truncated by default (`observability.log_ip`).

## Sentry and traces

- **Sentry** (`observability.sentry.dsn`) receives what calls for action: the pages E1000 and E1004 to E1007, a panic, an error line. That is at most `max_events_per_minute` per instance, grouped by code and operation. Never a subject, a claim, a challenge, a cookie or a query string. The `info` and `warn` lines of a request become its breadcrumbs.
- **OpenTelemetry traces** (`observability.tracing`, or the standard `OTEL_*` variables, which win), exported over OTLP gRPC or HTTP:
  - one span per request, named after its route;
  - one span per call to Hydra or to a webhook, and per Redis operation;
  - the `traceparent` of a proxy or a login app continues its trace.

  Off by default, at almost no cost.

## Live debug

To see the `debug` lines of the `app` log without redeploying, a **debug window** opens on every instance at once, for the chosen time: 15 min by default, at most `observability.debug_max_duration` (1 h). It can be limited to a flow, an app or a trace: the API's `flow`, `app` and `traceId` fields. Then the configured level comes back.

- From the screen: `/admin/log-level`, with the `admin` role.
- From the API: `PUT /admin/v1/log-level`, with the `admin:debug` scope.

  ```json
  { "debug": { "duration": "15m", "flow": "sql-2fa" } }
  ```

  `{"debug": null}` closes it.

Debug lines carry names, never values.

## Error codes

An error page shows a code and the request's trace identifier: searching the logs for this `trace_id` leads to the cause. An isolated user only has to start again from the application. What calls for action is a code that comes back in numbers.

| Code | HTTP | Cause | In numbers |
| --- | --- | --- | --- |
| E1000 | 500 | internal error, most often Redis | `state_errors_total`, the `app` log |
| E1001 | 400 | invalid challenge: forged, or sealed by a secret Hydra has removed | an attack (`failure_rate_limited_total`), or a rotation of `secrets.system` that is too fast |
| E1002 | 400 | session missing or expired: sign-in too long, another browser, going back, lost cookie | the alerts `HydraDispatcherSessionsLost` and `HydraDispatcherFlowAbandons` |
| E1003 | 400 | invalid skip: the skip memory does not match Hydra's request | rare: the `app` log |
| E1004 | 502 | Hydra unreachable, or its answer unusable | the alert `HydraDispatcherHydraErrors` |
| E1005 | 500 | inconsistent configuration: a flow names an app that does not exist | the admin: fix the flow |
| E1006 | 502 | a webhook failed | the alert `HydraDispatcherWebhookErrors`: the receiver |
| E1007 | 500 | invalid flow state, or a write conflict that persists | the alert `HydraDispatcherStateConflicts`, the `app` log |
| E1008 | 403 | invalid CSRF token: page open too long, cookies blocked | a page from another site that posts to the dispatcher |

## Limits

- **Failures per address**: beyond `security.failure_rate_limit` (20 per minute by default), an address that forges challenges or CSRF tokens gets 429 for 5 min. The count is in memory, per instance; an IPv6 address counts per /64. Not counted: an expired challenge, the emulated API's calls (a login app carries the challenge of any browser there), or what another site's page makes the browser load (`Sec-Fetch-Dest` other than `document`).
- **The admin API**: `admin.api.rate_limit_per_minute` per address (100).
- **Hydra**: `hydra.max_in_flight` concurrent calls (512). Beyond that, the call is not made: page E1004, with 503, and `hydra_rejected_total` counts the refusal.

## Shutdown and configuration

- **At shutdown** (SIGTERM), an instance answers 503 on `/ready` for `server.drain_delay` while still serving. It then gives the requests in flight 6 s, and cuts the others.
- **The configuration** in the database is read at startup, then every 60 s; the instance that writes a change applies it at once.
- **Useful commands**, through `kubectl exec deploy/hydra-dispatcher -- /hydra-dispatcher …`:
  - `config dump`: the database's configuration, in the seed format;
  - `config diff`: what `bootstrap -force` would change;
  - `secrets status`: the encrypted values and their key;
  - `admin list`, `client list`: the accounts and the API clients, without secrets.
