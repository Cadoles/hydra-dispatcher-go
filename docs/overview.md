# Understanding the dispatcher

This document explains what the dispatcher is for and how a sign-in goes through it, for whoever develops a login app, integrates the dispatcher or joins the project. It does not say how to deploy it (`deployment.md`), configure it (`configuration.md`) or operate it (`operations.md`). Words in *italics* are defined in the glossary, at the end.

## What it is for

[Ory Hydra](https://www.ory.sh/hydra/) is an OAuth2 and OpenID Connect server: it issues tokens to client applications, but authenticates no one itself. It delegates sign-in to **a single** *login app*, through three URLs of its configuration (`urls.login`, `urls.consent`, `urls.logout`) and an admin API.

The dispatcher takes that single place, and multiplies it: it has the user choose a way to sign in, a *flow*, then chains its *steps*, each handed to a real login app (a password, then a code by email, then accepting a charter, for example). Seen from Hydra, the dispatcher is the login app; seen from the login apps, it is Hydra: it serves them the same protocol, on an API that imitates Hydra's, the *emulated API*. Login apps written for Hydra therefore work behind it unchanged.

It replaces the Symfony dispatcher (`Cadoles/hydra-dispatcher`) and keeps its contracts: the URLs Hydra calls, the emulated API, the configuration format and the admin API `/admin/v1`.

## Flows, apps, steps

- An **app** is a login app declared to the dispatcher: its `login_url`, its `consent_url`, its `logout_url` if it has one, its *method* (the *amr* value it brings, `pwd`, `otp`…), and what identifies it when it calls the emulated API (its network addresses).
- A **flow** is an ordered sequence of steps, with a title, a description and an icon in each language, shown on the choice page; it can declare its *acr*.
- A **step** is an app at a position in a flow. It can require the *subject* it accepts to be the first step's (`subject_check: equal`), or the value of a claim from a previous step (`claim:email`): with the rule set, a step cannot authenticate someone other than the person the first step recognized. By default there is none (`none`). The final subject is always the first step's.

The same app can serve in several flows. For example, the flow `sql-2fa` chains `sql` (the password), `2fa` (a code by email) and `charter` (the charter); the flow `france-connect` chains `france-connect` and `charter`.

## A sign-in from end to end

```mermaid
sequenceDiagram
  participant C as OAuth2 client
  participant N as Browser
  participant H as Hydra
  participant D as Dispatcher
  participant A as Login app (one step)
  C->>N: redirects to Hydra (authorization)
  N->>H: GET /oauth2/auth
  H->>N: redirects to the dispatcher, ?login_challenge=L
  N->>D: GET / (choice page)
  D->>H: reads login request L (admin API)
  N->>D: POST / (the chosen flow)
  D->>N: redirects to the app, ?login_challenge=c1
  N->>A: GET login_url
  A->>D: reads login request c1 (emulated API)
  A->>D: accepts login c1 (subject)
  A->>N: redirects to the dispatcher
  N->>D: GET /oauth2/auth?ref=…
  D->>N: redirects to the app, ?consent_challenge=c1'
  A->>D: reads the consent request, accepts the consent (claims, context)
  A->>N: redirects to the dispatcher
  Note over N,A: … the same for each step of the flow
  D->>H: accepts login L (subject, acr, amr, context)
  H->>N: redirects to the dispatcher, ?consent_challenge=C
  N->>D: GET /consent
  D->>H: accepts consent C (scopes, merged claims)
  H->>N: redirects to the client, with a code
```

1. The client sends the browser to Hydra. Hydra creates a *login request* and sends the browser back to its login URL, the dispatcher, with its *challenge*.
2. The dispatcher reads the login request (from Hydra's admin, or by decrypting it itself with Hydra 2.2), creates the state of the sign-in, and shows the **choice page**: the flows this client may use.
3. The user chooses. The dispatcher sends the browser to the first app, with a challenge of its own, specific to this step: never Hydra's.
4. The app plays its usual protocol, against the emulated API: it reads the login request, authenticates the user, accepts the login; then, back through the dispatcher, it reads the consent request and accepts the consent, with the claims it provides (an email address, a name…).
5. The dispatcher moves on to the next step. It gives each app the `id_token` claims of the previous steps (`x_dispatcher_claims`), filtered by what the app declares it receives (`receive_claims`; all of them if the app declares nothing): that is how the second-factor app knows which address to send the code to.
6. Once every step is done, the dispatcher accepts the login at Hydra: the first step's subject, the flow's acr, the amr (each step's method), and the *context* each step gave to its consent accept, merged (the last one wins). The login *webhook*, if configured, runs just before.
7. Hydra sends the browser back to the consent URL, the dispatcher. The dispatcher accepts the consent with the requested scopes and the steps' claims merged (the last one wins; a `null` erases nothing), after the consent webhook; or it first shows a consent screen, depending on the configuration and the client. With `consent.claims_filter: strict`, a claim that no granted scope covers is not sent.
8. Hydra delivers the code to the client, which exchanges it for its tokens.

The user can go back to the choice at any time: an app can show the link the dispatcher gives it (`x_dispatcher_restart_url`), except when the flow is imposed.

### What a login app must do

An app that works behind Hydra works behind the dispatcher, with a few differences:

- its Hydra admin URL points to the dispatcher (v2 paths `/admin/oauth2/auth/requests/…`, or v1 without `/admin`);
- the challenge arrives in the query (`login_challenge`, `consent_challenge`, `logout_challenge`); the app reads the request, accepts or rejects it, and sends the browser to the `redirect_to` of the answer;
- `skip` is always `false`: the dispatcher has already handled Hydra's skip; after the first step, `subject` is already filled in, with the first step's;
- a replayed call (a double submission, a browser going back) receives the same `redirect_to`, with 200 on an accept, 410 on a read: to be followed like a normal answer;
- it finds the previous steps' claims in `x_dispatcher_claims`, and puts its own in the `session.id_token` of its consent accept;
- the `context` of its login accept comes back only to itself, in its consent request; the `context` of its consent accept goes to Hydra, merged with the other steps';
- if it declares a `logout_url`, it receives a `logout_challenge` there at logout: it reads the request, accepts it, and follows the `redirect_to`.

### Choosing the flow

The choice page offers only the enabled flows the client may use:

- a client can be restricted to certain flows (`metadata.dispatcher.flows` of the Hydra client); if none remains, the login is rejected;
- a client that asks for a level (`acr_values`) is offered only the flows whose acr is among them, if there are any. If no flow declares any of them, all remain offered, and the acr sent says what was done: OpenID Connect makes `acr_values` a request, not a requirement, and it is up to the client to judge. The setting `acr_values_mode: require` rejects the login in that case (`unmet_authentication_requirements`);
- a client can designate a flow with the value `urn:hydra-dispatcher:preferred-app:<flow id>` in its `acr_values`: that flow is then *imposed*, without the page, if it is among the offered flows;
- a single possible flow is picked automatically if `app_auto_select` is true; it is imposed if the client's restriction is what leaves only that one;
- the last flow chosen in this browser can be preselected.

The choice page, the consent page, the logout confirmation and the errors are the dispatcher's only pages. They are in the user's language (the client's `ui_locales`, or the choice made on the page) and can carry a theme (see `themes.md`).

## The emulated API

It is Hydra's admin API, as the login apps call it: read, accept or reject a login request, a consent request, a logout request. It is served under Hydra v2's paths (`/admin/oauth2/auth/requests/…`) and under Hydra v1's, without `/admin`, which the Symfony dispatcher served (deprecated, kept for the migration). Its answers have the shape of Hydra's, with a few extra members prefixed `x_dispatcher_` (the previous steps' claims, the link back to the choice, the device value of the pre-check).

Only declared apps have access to it, each for its own steps: the dispatcher recognizes them by their network address. (A client-certificate mode, `auth_mode: mtls`, exists in the configuration but is not served yet: the dispatcher does not serve TLS, and refuses every call from an app declared that way.) An app never sees Hydra's challenge, only those the dispatcher issues to it.

## What the dispatcher keeps

- **The configuration** (apps, flows, settings, API clients, admin accounts, scope catalogue) lives in a **Postgres** database. The `dispatcher.yaml` file describes the infrastructure and a *seed*: the initial configuration, which `bootstrap` writes to the database. After that, the admin edits it in the database: the instance that writes applies it at once, the others reread it within a minute.
- **Sign-ins in progress** live in a state store: **Redis** (or Dragonfly), or memory for a single instance. A sign-in holds one key there, for the length of the journey.
- **The browser** carries a few cookies: sealed, the *skip memory* and the pre-check's device when the pre-check is active; in clear, the CSRF protection of the journey, the language and the last flow chosen.

Instances are therefore interchangeable: run as many as the load requires, behind a load balancer, without session affinity.

## The skip

Once signed in, the user keeps a session at Hydra. At the next sign-in, for another client or the same one, Hydra signals it (`skip`): there is nothing to ask again. The dispatcher then accepts directly, without the choice page or any app (the consent screen may show, depending on the configuration and the client), reusing what the previous sign-in had accepted: it keeps that, encrypted, in the cookie `dispatcher_remember`. If this cookie is missing, or no longer matches (another session, a changed flow, other scopes or another audience), it runs the journey again, and checks at the end that it is indeed the same subject Hydra knows. By default, the same scopes are required: a client that asks for fewer than the one that wrote the cookie runs the journey again. The setting `skip_scopes` relaxes this rule, for a partner that asks only for `openid` after the portal for example; see [configuration](configuration.md).

## Logout

When a client logs the user out, Hydra sends the browser to the logout URL, the dispatcher.

1. If the request does not come from a client that proves who it is (`id_token_hint`), the dispatcher first asks for confirmation: another site cannot log the user out behind their back. The same if the `id_token` belongs to a user other than the browser's. The same user's, even from an older session (after a partner's `prompt=login`, which opens a new one), logs out without a question.
2. It accepts the logout at Hydra, then sends the browser through each app the session used that declares a `logout_url`: each receives a `logout_challenge`, reads it and accepts it on the emulated API, closes its own session and follows the `redirect_to`, which sends the browser back to the dispatcher; the dispatcher moves on to the next one. Without a record of the session's apps (the skip memory absent), it goes through all those that have a `logout_url`, or none, depending on `logout.propagate_without_record`; an app that declares `receive_claims` then receives an empty subject and `sid`.
3. After the last one, it sends the browser back to Hydra, which completes the logout and notifies the clients.

This is best effort: an app that does not answer stops the chain on the browser's side; Hydra's session is then deleted at the next sign-in in this browser.

## Webhooks

Two optional URLs, called just before accepting at Hydra: at the login accept, and at the consent accept. The webhook receives what the dispatcher is about to send (the subject, the acr, the amr, the context; the consent's claims) and can modify it. The calls are signed (`X-Dispatcher-Signature`, an HMAC with the key `secrets.webhook_signing_key`). A failing webhook stops the sign-in on an error page, which the user can reload. A portal uses it, for example, to complete the claims with its own data. The protocol is described in `webhooks.md`.

## The pre-check of a step

An extension, off by default. Before a step that asks for it (never the first one), the dispatcher asks its app, server to server, whether the user is already known on this device; if the app says yes, the step is skipped. The intended case: a second factor with "remember this device".

- The dispatcher sets a device cookie in the browser, and gives each app a value derived from it (`x_dispatcher_device`): an app cannot recognize another app's device.
- After a successful second factor, the app remembers this value for the user, for as long as it chooses.
- At the next sign-in, the dispatcher asks it, with a signed call, whether it knows this pair; the app answers with a signed answer. The dispatcher does not ask when the client requires a fresh authentication (`prompt=login`, `max_age`), or when the client asks for the acr the flow will send (its own, or failing that the number of steps capped at 2) without `skip_check_allowed_acr` allowing it. Any error, any timeout (300 ms), makes the step run normally.
- The context of the login accept says so: `x_dispatcher_skipped_steps` lists the apps of the skipped steps. The login webhook receives it. Neither the consent webhook nor the client sees it, unless the login webhook copies it under another key of the context, which the consent webhook can turn into a claim.

The reference app (`examples/skipcheck-app`) implements it; the protocol is described in its README.

## Administration

- **The screens**, under `/admin`: apps, flows and their steps, settings, Hydra clients, the scope catalogue, API clients, accounts, the log level. A flow is enabled or disabled from the list. The screens are dark by default; a button at the top turns them light, for the browser. Two roles: `admin` (everything) and `viewer` (reads the apps and the flows, and changes its own password). Sign-in by password, or through an OpenID Connect provider.
- **The API**, under `/admin/v1`, the same as the Symfony dispatcher's, described by its OpenAPI spec (`api/openapi.yaml`) and browsable under `/admin/v1/docs`: clients authenticated by their secret obtain a token (`/admin/v1/token`), limited to their scopes (`admin:apps`, `admin:flows`…).
- **The command line** of the binary: `migrate`, `bootstrap`, `admin` (accounts), `client` (API clients), `config dump|diff`, `secrets status|rekey`.

Every change is checked before it is written (a step on an app that does not exist, a flow without steps are refused), and recorded in the audit log.

## What can be observed

- `/health` (the process answers) and `/ready` (the instance serves; 503 only while it stops) for the probes. The state of Hydra, the database and Redis is in the answer of `/ready` and in the metric `hydra_dispatcher_ready_check_up`, without changing its status code: a shared outage does not take every instance out at once.
- Prometheus metrics (`/metrics`), on the service port or on a separate port that the ingress does not expose.
- Three JSON logs, told apart by `log_type`: the service, access, audit (successful or failed sign-ins, logouts, configuration changes).
- Errors to Sentry, OpenTelemetry traces, if configured.
- Error pages carry a code (`E1001` invalid challenge, `E1002` session missing or expired, `E1004` Hydra unavailable…) and the request's trace identifier, which leads to its cause in the logs.

## Glossary

| Term | Meaning |
| --- | --- |
| **acr** | the authentication level announced to the client; the flow's, or failing that, the number of steps done, capped at 2 |
| **amr** | the authentication methods used (`pwd`, `otp`…); the method of each app of the flow, or, with `aggregate_amr_from_login_request`, the amr each app sent |
| **app** (login app) | an application that authenticates the user for one step: a password, a code, an external provider |
| **challenge** | the identifier of a request in progress (login, consent, logout); Hydra's for the dispatcher, the dispatcher's for the apps |
| **claims** | the information about the user that will go into their tokens (address, name…), provided by the apps at their consent |
| **client** | the application that asks Hydra for tokens (the portal, a partner service) |
| **consent** | the second phase of an OAuth2 sign-in: the rights (scopes) granted to the client, and the claims it receives |
| **context** (`context`) | a free-form object attached to an accept; each step's consent-accept context goes to Hydra, merged, and comes back to the consent webhook; the login-accept context comes back only to the app itself |
| **emulated API** | Hydra's admin API, served by the dispatcher to the login apps |
| **flow** | a way to sign in: a sequence of steps, offered on the choice page |
| **login request** | the sign-in request in progress, which Hydra (or the dispatcher, for an app) describes and which is accepted or rejected |
| **scope** | a right the client asks for (`openid`, `email`…); the scope catalogue says which claims each one covers |
| **seed** | the initial configuration described in `dispatcher.yaml`, which `bootstrap` writes to the database |
| **skip** | Hydra's signal that a session already exists: nothing to ask again |
| **skip memory** | the encrypted cookie `dispatcher_remember`, which lets the dispatcher accept a skip without running the journey again |
| **step** | an app at its position in a flow |
| **subject** | the identifier of the user that will be in their tokens; the one the first step accepts |
| **webhook** | a URL called before accepting at Hydra, which can modify what will be sent |
