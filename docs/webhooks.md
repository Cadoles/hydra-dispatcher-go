# Webhooks

Two settings of the seed each name a webhook, called just before accepting at Hydra:

- `login_accept_webhook_url`, before the login accept (the last step's, or a skip's);
- `consent_accept_webhook_url`, before the consent accept.

Empty, no call. The webhook receives what the dispatcher is about to send to Hydra and can modify it (`overview.md`, "Webhooks").

## Three forms

Those of the Symfony dispatcher:

- **an `https://` URL** (or `http://` with `tls.allow_http`): a `POST` of JSON, signed;
- **a `file://` URL**: the program, run without arguments;
- **without a scheme**, a command line, split on spaces (double quotes protect them) and run without a shell.

The image contains a shell (busybox) and jq: a script that starts with `#!/bin/sh` runs, and so does jq alone (`jq -c -f /etc/dispatcher/webhooks/login.jq`). It has no package manager. Another tool is copied into an image built from this one (`COPY --from=`), as a static binary or with its libraries.

## They must be idempotent

A skip calls them again on what the cookie `dispatcher_remember` kept, which has already gone through them. A webhook that adds a group or a prefix would therefore add it at each skip. A reload after a failure calls them again too.

## Over HTTP

- `secrets.webhook_signing_key` is required.
- The timeout is 5 s. No proxy from the environment, no redirect followed.
- An idle connection is closed after 30 s, as towards Hydra, below the idle timeout of common load balancers; over HTTP/2, a silent connection is probed with a ping.
- `webhooks.ca_file` replaces the system's authorities.

Each call is signed:

```
X-Dispatcher-Timestamp: <Unix seconds>
X-Dispatcher-Signature: hex(HMAC-SHA256(key, timestamp + "." + body))
```

The receiver must refuse a signature that does not verify, and a timestamp more than 5 minutes old. To change the key: `rotation.md`.

## As a program

- It receives the request followed by a newline on its standard input, answers on its standard output and exits with code 0.
- It has `webhooks.process_timeout` to do so (5 s by default); at most `webhooks.max_processes` run at a time (32).
- It runs in its own process group, killed when it ends as when it times out: whatever it leaves behind dies with it, a daemon included. In the image, `tini` is PID 1 and reaps the orphans; a derived image that does without it is started with `docker run --init`.
- It sees only `PATH`, `HOME`, `LANG`, `LC_ALL` and `TZ` of the environment. It can still read the dispatcher's environment in `/proc/1/environ`: that is why a secret given by an environment variable is warned about at startup (`configuration.md`, "How it is read").
- What it writes on its standard error is lost.
- An empty standard output changes nothing.

## What they receive and can answer

| Webhook | Receives | Can answer |
| --- | --- | --- |
| login | `challenge`, `subject`, `acr`, `amr`, `context`, `remember`, `remember_for`, `browser` (`ip`, `user-agent`), `client` (`client_id`, `client_name`, `logo_uri`, `tos_uri`, `policy_uri`) | `subject`, `acr`, `amr`, `context`, `remember`, `remember_for` |
| consent | `challenge`, `subject`, `acr`, `amr`, `context` (the login's), `grant_scope`, `grant_access_token_audience`, `access_token`, `id_token`, `browser`, `client` | `grant_scope`, `grant_access_token_audience`, `access_token`, `id_token` |

The `challenge` is Hydra's, about 1.5 KB since Hydra 2.2: do not check its format.

Scopes or audiences that the consent webhook widens prevent the skip at the next sign-in, which must ask for the same ones.

## The answer

- An absent member stays as it was; an unknown member is ignored.
- `null` removes `acr`, `remember` or `remember_for`, and empties `context`.
- `[]` stands for an empty `context`, `access_token` or `id_token`, or an empty answer.
- Over HTTP: status 200 and `application/json`.
- 1 MiB at most, over HTTP as on standard output.

Any other answer stops the sign-in: another status, a wrong type, a non-empty list, an empty `subject`. The user sees page E1006; nothing is rejected at Hydra, and a reload calls the webhook again. The log line `webhook.failed` names the host or the program, the status or the exit code, and the faulty member, never a value.
