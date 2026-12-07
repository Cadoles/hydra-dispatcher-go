# Rotating the keys

This document says how to change each key and each certificate of the dispatcher without an outage, and what to do after a leak. It assumes `configuration.md` has been read (the `secrets` section).

## The principle

A key the dispatcher reads back is a **keyring**: an active key, which encrypts or signs, and **previous** keys, which only decrypt or verify. With several instances, a rotation therefore takes three deployments, so that no instance receives what it cannot read:

1. **Distribute**: add the new key to the previous ones, everywhere. Every instance can read it; none uses it yet.
2. **Promote**: the new key becomes the active one, the old one moves to the previous ones. An instance not yet redeployed still reads what the others write, thanks to step 1.
3. **Remove** the old key, once nothing it sealed is in use any more.

A key is generated with `openssl rand -hex 32`. Each one can be given by a file (`_file`), the previous ones one per line.

| Key | Protects | Previous keys | Remove the old one after |
| --- | --- | --- | --- |
| `secrets.cookie_key` | the cookies: the skip memory, the admin session, the pre-check's device | `secrets.cookie_keys_previous` | `login_remember_for` (24 h by default); see below for the device |
| `secrets.challenge_key` | the challenges issued to the apps, the skip marker, the logout challenges | `secrets.challenge_keys_previous` | `challenge_ttl` (1 h) and `hydra.login_consent_ttl` (30 min), whichever is longer |
| `secrets.encryption_key` | the configuration's secret values in the database | `secrets.encryption_keys_previous` | `secrets rekey`, then `secrets status` with no value under the old one |
| `admin.api.private_key` | the admin API's tokens | `admin.api.public_keys_previous` (the public keys) | `admin.api.token_ttl` (15 min) |
| `secrets.webhook_signing_key` | the webhooks' signature | none: the receivers accept both | when the receivers accept only the new one |
| `secrets.audit_key` | the subjects' pseudonyms in the audit | none | not applicable: the pseudonyms change |
| `skip_check_key` (per app) | an app's pre-check | none | in the same move as the app |
| `hydra.system_secrets` | decrypting Hydra's challenges | the list itself | with Hydra, `hydra.login_consent_ttl` after |

## `secrets.cookie_key`

The three steps of the principle, with `secrets.cookie_keys_previous`.

A cookie sealed by a removed key becomes unreadable; it is not resealed with the new key when it is read. Depending on the cookie:

- **the skip memory**: the skip is ignored, the user signs in again once;
- **the admin session**: the user has to sign in to the screens again;
- **the pre-check's device**, which lives 400 days: the browser receives a new device, and the app asks for its factor once, then remembers it again.

Keeping the old key for `login_remember_for` is enough for the skip memory. Not to ask for the factor again on trusted devices, it would have to be kept as long as they last at the app: that is a choice. A rotation after a leak removes the old key at once.

## `secrets.challenge_key`

The three steps, with `secrets.challenge_keys_previous`. Remove the old key once `challenge_ttl` and `hydra.login_consent_ttl` have passed: a sign-in started before the rotation does not live longer. A sign-in still in progress whose step challenge was signed by a removed key fails, and the user starts again.

**Without `secrets.audit_key`**, the audit's pseudonyms are derived from `challenge_key`: its rotation changes them. Setting an `audit_key` before the first rotation keeps the pseudonyms stable.

## `secrets.encryption_key`

It encrypts the configuration's secret values in the database: the `client_secret` of the admin's SSO, the apps' `skip_check_key`. These values do not expire: they must be re-encrypted before the old key is removed. This takes four steps:

1. **Distribute**: the new key in `secrets.encryption_keys_previous`, everywhere.
2. **Promote**: the new one becomes `secrets.encryption_key`, the old one moves to the previous ones. Later writes use the new one.
3. **Re-encrypt**: `hydra-dispatcher secrets rekey` re-encrypts with the new key, in one transaction, everything a previous key had encrypted. The command can be run again safely.
4. **Check, then remove**: `hydra-dispatcher secrets status` lists each encrypted value and its key. It exits with code 1 if one of them is held by no key of the configuration. The metric `hydra_dispatcher_encrypted_values{kid}` counts the values per key. When no value is left under the old key, remove it.

**Never remove a key under which a value is still encrypted**: the configuration becomes unreadable, and an instance that starts stops on the error.

## `admin.api.private_key`

The pair that signs the admin API's tokens. Each token carries the `kid` of its key: the first 16 hexadecimal characters of the SHA-256 of the public key.

1. **Generate** a pair: EC P-256, or RSA of at least 2048 bits.
2. **Distribute** the new public key in `admin.api.public_keys_previous`, everywhere: every instance will accept the tokens it signs.
3. **Promote**: the new pair in `admin.api.private_key` and `admin.api.public_key`, the old public key in `public_keys_previous`.
4. **Remove** the old public key after `admin.api.token_ttl`: the tokens it signed have expired.

The API clients request a token again as usual: nothing changes for them.

## `secrets.webhook_signing_key`

The dispatcher only signs: the receiver verifies (`X-Dispatcher-Signature`, see `webhooks.md`). There are no previous keys. The rotation therefore happens on the receivers' side:

1. **The receiver** accepts the old and the new key.
2. **The dispatcher** moves to the new key.
3. **The receiver** accepts only the new one.

A receiver that does not verify the signature has nothing to do: only the dispatcher changes.

## `skip_check_key`, the pre-check key

One key per app, shared with it: the dispatcher signs its question, the app signs its answer. It is encrypted in the database, and is changed:

- on the dispatcher's side, through the app's screen, through the API (`PUT /admin/v1/apps/{id}`), or through the seed (`skip_check_key`, then `bootstrap -force`);
- on the app's side: depending on the app (`SKIPCHECK_APP_KEY` for the reference app).

There are no previous keys. Change both sides as close together as possible. Between the two changes, the signatures no longer match: the pre-check fails, the step runs normally, and the factor is asked for. Nothing is wrongly granted. `step_skips_total{result}` shows these failures.

## `secrets.audit_key`

It pseudonymizes the subjects of the audit log, without previous keys. Changing it changes every pseudonym from that moment on: a SIEM no longer links the lines from before to those after. Plan it with its users.

## `hydra.system_secrets`, Hydra's secrets

With Hydra 2.2 and later, the dispatcher decrypts the challenges with Hydra's `secrets.system`: the same list, in the same order. It follows Hydra's rotation.

1. **Hydra**: the new key at the head of `secrets.system`, the old one second. **The dispatcher**: the same list, deployed at the same time.
2. After `hydra.login_consent_ttl`, remove the old key on both sides.

Nothing breaks if the dispatcher does not have the right list yet: a challenge it cannot decrypt goes through Hydra's admin API, at the cost of a call. The alert `HydraDispatcherDecryptErrors` reports it. On the other hand, Hydra itself refuses (404) a challenge sealed by a secret it removed from its list: the user gets E1001. Hence the old key kept second, for the lifetime of a request.

## Certificates

- **Hydra's authority** (`tls.ca_file`) and **that of the webhooks and the pre-check apps** (`webhooks.ca_file`) replace the system's authorities for these targets. To change authority, put the old and the new one in the file (several PEM certificates one after the other), redeploy, change the targets' certificates, then remove the old one. A certificate renewed by the same authority needs nothing.
- **Pinning** (`tls.pinned_spki_sha256`) is not supported yet.

## Other secrets

- **The database and Redis**: their password is in `store.dsn` and `state.redis_dsn` (or their `_file`), read at startup. Change the password on the server while keeping the old one valid, redeploy the dispatcher, then remove the old one.
- **Admin accounts**: `hydra-dispatcher admin update <name> -password-stdin`, or the account's screen.
- **Admin API clients**: `hydra-dispatcher client update <id> -new-secret`, or the screen. The new secret is shown only once.
- **Hydra's clients**: their secret is changed in the Hydra clients screen. The screen flags those past `admin.client_secret_max_age`.

## After a leak

Go fast rather than smoothly:

- **`cookie_key`, `challenge_key`**: promote the new key and remove the old one in the same deployment. Users in the middle of a sign-in start again, those who had a skip sign in again once.
- **`encryption_key`**: merge steps 1 and 2. During the deployment, an instance not yet redeployed can no longer read what is encrypted under the new key: it keeps its previous configuration, refuses the admin's writes (422 or 500, the message names the missing key), and would not restart. Run `secrets rekey` once every instance is redeployed, check with `secrets status`, then remove the old key. Also change the secrets it protected: the `client_secret` of the admin's SSO at the provider, the `skip_check_key` with their apps.
- **`admin.api.private_key`**: a new pair, without keeping the old public key. Tokens in use are refused, and the clients request new ones.
- **`webhook_signing_key`, `skip_check_key`**: change both sides at once. During the gap, the webhooks fail (E1006) or the steps run.
