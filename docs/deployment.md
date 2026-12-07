# Deploying the dispatcher

This document is for whoever deploys the dispatcher: it says what to deploy, what is needed beforehand, and how to install it, check it, upgrade it and roll it back. It assumes `overview.md` has been read; the configuration is detailed in `configuration.md`, operations in `operations.md`. It says nothing specific to a given deployment: each one documents its own next to its manifests.

## What gets deployed

**An image**, `ghcr.io/cadoles/hydra-dispatcher-go`, published per version (`x.y.z`, plus `x.y` and `latest`); up to 1.2.4, it was published on `reg.cadoles.com/cadoles/hydra-dispatcher-go`. It contains the `hydra-dispatcher` binary, on Alpine since 1.3.0, with a shell (busybox) and jq for webhooks run as local programs, without a package manager or OpenSSL, under a non-root user (uid and gid 65532, those of the previous versions, on distroless); it listens on port 8080 and probes itself (`HEALTHCHECK`). Pin it by its digest, and verify its signature with the repository's public key, `cosign.pub`:

```sh
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
```

(`--insecure-ignore-tlog`: the signature is not recorded in the public transparency log; the key alone is authoritative.)

The same binary does everything, through its subcommands: `serve` (the service), `migrate`, `bootstrap`, `admin`, `client`, `config`, `secrets`, `healthcheck`, `theme check`, `version`.

**The objects**, on Kubernetes:

- a **Deployment** that runs `serve`, with its probes: `/health` for liveness (the process answers), `/ready` for readiness. `/ready` answers 200 as soon as the instance serves, and 503 only while it stops. The state of Hydra, the database and Redis appears in its answer, in the log and in the metric `hydra_dispatcher_ready_check_up`, without changing the status code: a dependency shared by every instance would otherwise take them all out at once, whereas an instance that stays up serves the user a clear error page. The probe's timeout must be over 2 s, the time these checks take;
- an initialization **Job**, run before each deployment: `migrate`, then `bootstrap`, in two containers (`migrate` as an init container), each with its own logs and its own failure. A Job runs when it is created, with no other trigger: deleted after it ends (`ttlSecondsAfterFinished`), it is recreated, and run again, each time the manifests are applied, by Flux at each reconciliation. Run again, it changes nothing: the database is up to date, the seed writes only what is missing, the import of the Symfony accounts is already done;
- a **Service** to port 8080;
- an **Ingress** for the browsers. **The dispatcher serves at the root**: if its public URL has a path (`server.base_url: https://example.org/auth/dispatcher`), the Ingress must remove that path before passing the request on. Without that, every page answers 404. The dispatcher puts the path back in front of the links of its pages. The probes, the login apps and anything that calls the Service directly do not use the prefix;
- a **ConfigMap** that carries `dispatcher.yaml`, mounted read-only;
- a **Secret** for the keys and the database URL. With `envFrom`, its keys are the names of the variables that `dispatcher.yaml` reads as `${VAR}`: in the example of `configuration.md`, `DISPATCHER_COOKIE_KEY`, `DISPATCHER_CHALLENGE_KEY`, `DISPATCHER_ENCRYPTION_KEY` and `DATABASE_URL`. They can also be given as mounted files (`configuration.md`, "How it is read").

At shutdown (SIGTERM), the instance answers 503 on `/ready` for `server.drain_delay` while still serving, the time for Kubernetes to remove it from the Service; then it gives the requests in flight 6 s. Under Kubernetes, set `drain_delay: 5s`, and a `terminationGracePeriodSeconds` of at least `drain_delay` + 10 s.

The file system can be read-only (`readOnlyRootFilesystem`): the dispatcher writes nothing to disk, except an audit log sent to a file.

An example, to adapt:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hydra-dispatcher
spec:
  replicas: 2
  selector:
    matchLabels: { app.kubernetes.io/name: hydra-dispatcher }
  template:
    metadata:
      labels: { app.kubernetes.io/name: hydra-dispatcher }
    spec:
      # at least server.drain_delay (5s) + 10 s
      terminationGracePeriodSeconds: 20
      containers:
      - name: hydra-dispatcher
        image: ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
        args: ["serve"]
        ports:
        - { name: http, containerPort: 8080 }
        - { name: metrics, containerPort: 9142 }   # with observability.metrics.listen: ":9142"
        env:
        - { name: DISPATCHER_CONFIG, value: /etc/hydra-dispatcher/dispatcher.yaml }
        envFrom:
        - secretRef: { name: hydra-dispatcher }
        livenessProbe: { httpGet: { path: /health, port: 8080 }, periodSeconds: 15 }
        readinessProbe: { httpGet: { path: /ready, port: 8080 }, periodSeconds: 5, timeoutSeconds: 3 }
        securityContext: { readOnlyRootFilesystem: true }
        volumeMounts:
        - { name: config, mountPath: /etc/hydra-dispatcher, readOnly: true }
      volumes:
      - name: config
        configMap: { name: hydra-dispatcher }
---
apiVersion: batch/v1
kind: Job
metadata:
  name: hydra-dispatcher-migrate
spec:
  template:
    spec:
      restartPolicy: OnFailure
      initContainers:
      - name: migrate
        image: ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
        args: ["migrate"]
        # the same env, envFrom and volumeMounts as the Deployment
      containers:
      - name: bootstrap
        image: ghcr.io/cadoles/hydra-dispatcher-go@sha256:<digest>
        args: ["bootstrap"]
        # the same env, envFrom and volumeMounts as the Deployment
      volumes:
      - name: config
        configMap: { name: hydra-dispatcher }
---
apiVersion: v1
kind: Service
metadata:
  name: hydra-dispatcher
spec:
  selector: { app.kubernetes.io/name: hydra-dispatcher }
  ports:
  - { name: http, port: 80, targetPort: http }
---
# ingress-nginx: /auth/dispatcher/… reaches the dispatcher without its prefix
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: hydra-dispatcher
  annotations:
    nginx.ingress.kubernetes.io/use-regex: "true"
    nginx.ingress.kubernetes.io/rewrite-target: /$2
spec:
  rules:
  - host: example.org
    http:
      paths:
      - path: /auth/dispatcher(/|$)(.*)
        pathType: ImplementationSpecific
        backend:
          service: { name: hydra-dispatcher, port: { name: http } }
```

The metrics port (9142) is not in the Service: Prometheus reads it on the pods, and the Ingress does not expose it.

Outside Kubernetes, the principle is the same: `migrate` and `bootstrap` before each start, then `serve`.

## Prerequisites

- **Ory Hydra**, 2.1 or 2.2:
  - its URLs `urls.login`, `urls.consent` and `urls.logout` point to the dispatcher (its root, `/consent`, `/logout`, under its public URL);
  - its admin API (port 4445) can be reached from the dispatcher, and preferably only from it and from known callers (a `NetworkPolicy`);
  - on 2.2, giving the dispatcher Hydra's `secrets.system` lets it decrypt the challenges itself, without calling the admin API at each request (`hydra.system_secrets`); without them, it validates the challenges through the admin API, as on 2.1.
- **A Postgres database**: a database and a role that owns it, which `migrate` fills. The CI runs Postgres 17.
- **Redis**, or Dragonfly, as soon as the dispatcher runs more than one instance: the sign-ins in progress live there, shared. A single instance can keep its own in memory, lost when it restarts. The CI runs Redis 7; hydra-dev, Dragonfly.
- **The keys**, to generate once and keep secret (`configuration.md`, `secrets`): `secrets.cookie_key`, `secrets.challenge_key`, `secrets.encryption_key`, and `secrets.webhook_signing_key` if webhooks are configured. Each is 32 bytes:

  ```sh
  openssl rand -hex 32
  ```

  The admin API signs its tokens with a key pair (EC P-256, or RSA): `admin.api.private_key`.
- **The network**:
  - the addresses of the reverse proxies in front of the dispatcher (`server.trusted_proxies`), and only them, so that it reads the browsers' real address in `X-Forwarded-For`. An address in this list can pass itself off as any other: putting the whole pod network there would let every pod get past the allowlists of the admin and the emulated API;
  - the networks the login apps call the emulated API from (`security.emulated_api_authorized_hosts`), and each app's addresses (`allowed_sources`);
  - where the admin and `/metrics` will be reached from (`security.admin_authorized_hosts`, by default the private networks `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`). Loopback is not among them: through `kubectl port-forward`, which reaches the pod from `127.0.0.1`, the admin and `/metrics` answer 403. Go through the Ingress from an authorized network, or add `127.0.0.1/32` to the list.
- **The login apps**, configured with the dispatcher's URL as if it were Hydra's admin URL: in the cluster, the Service's, without a prefix (`http://hydra-dispatcher`). Their calls then arrive with their pod's address, which must be in `emulated_api_authorized_hosts` and in their app's `allowed_sources`.

## Installing

1. Create the database, the role and the Secret of the keys.
2. Write `dispatcher.yaml`: the infrastructure, then the seed, the apps and the flows (`configuration.md`).
3. Run `migrate`, then `bootstrap -dry-run`, which says what it would write without writing anything: read it over. Then `bootstrap`.
4. Create the first admin account, either:
   - `hydra-dispatcher bootstrap -create-admin admin -password-file <file>`, in the Job: the account is created if it does not exist, left as it is otherwise;
   - `hydra-dispatcher admin create <name> -role admin -password-file <file>`.

   The password is read from a file or from standard input, never from an argument: the process list shows those.
5. Create the admin API clients, if any are needed: `hydra-dispatcher client create <id> -scopes admin:apps,admin:flows`, whose secret, generated if not given, is shown only once. Or declare them in the seed.
6. Deploy `serve`.

`serve` can migrate and bootstrap by itself at startup (`serve.migrate`, `serve.bootstrap`): that is meant for development. In production, the Job does it, explicitly.

## Checking

- `/health` and `/ready` answer 200.
- At startup, the log says Hydra's mode: `hydra.mode`, `decrypt` (the challenges decrypted) or `fallback` (validated through Hydra's admin API). It also reports what is accepted but doubtful (`config.warning`), for example an allowlist open to everyone.
- One sign-in from end to end through each flow, then a second sign-in in the same browser (the skip), then a logout.
- The admin: a sign-in to the screens, and `hydra-dispatcher config dump`, which renders the database's configuration in the seed format.
- The metrics (`/metrics`) and the three logs (service, access, audit); the latency and the load on Hydra, against the reference measurement.

## Importing from the Symfony dispatcher

The admin accounts and the API clients are imported automatically, by `bootstrap`; the configuration, by the `symfonyimport` tool, which is not in the image: it runs from the repository's sources, with Go.

- **The admin accounts and the API clients**, with `store.symfony_import_dsn` (or `_file`): the Symfony database, to give to the Job, not to the Deployment. After the seed and `-create-admin`, `bootstrap` copies them from the Symfony database into the Go one, once:

  | Situation | What `bootstrap` does |
  | --- | --- |
  | empty setting | nothing |
  | Symfony database absent, or without its tables | a log line (`symfony_import.absent`), then it carries on |
  | import never done | the copy, each line written to standard output like the seed's changes, to the audit log (`symfony import`), then a mark in the database |
  | import already done (the mark) | nothing (`symfony_import.done_before`) |
  | another error: password refused, database unreachable | failure |
  | an account or a client that the Go rules refuse | failure, each refusal named, nothing of the import written |

  What the Go database already has, from the seed or from `-create-admin`, is kept as it is. A client whose secret is not a bcrypt hash (kept in clear by the Symfony CLI, it never had a token) is left out, with a warning. The mark prevents an account deleted in the Go admin from coming back at the next deployment, as long as the Symfony database exists; once that database is deleted, the setting can go. `bootstrap -dry-run` says what the import would write. To import again, after a rollback for example: `symfonyimport accounts` by hand, below, or delete the `symfony_import` row from the Go database.

- **The configuration**: `symfonyimport export` reads the admin API of the running Symfony dispatcher and writes the apps, flows and settings in the seed format, to standard output; to read over, then to give to `bootstrap`. A Symfony `dispatcher.yaml` can also be imported directly, once its `%env(VAR)%` are rewritten as `${VAR}`.

  ```sh
  go run ./tools/symfonyimport export -url https://old-dispatcher -client-id <client> -client-secret-file <file> > seed.yaml
  ```

  **The exported apps have no `allowed_sources`**: the Symfony dispatcher had none. Declare them for each app before `bootstrap`. Without them, any address of `emulated_api_authorized_hosts` can accept the steps of any app.

- **The same, by hand**: `symfonyimport accounts` copies them from the Symfony database into the Go one, each refusal named before anything is written; an account or a client already present is left as it is. `-dry-run` says what it would write. It neither reads nor sets `bootstrap`'s mark.

  ```sh
  go run ./tools/symfonyimport accounts -config dispatcher.yaml -symfony-dsn-file <file> -dry-run
  ```

- **The Symfony environment variables** left in the container are read as a fallback, with a warning, when the file does not set the matching key (`configuration.md`, "The Symfony dispatcher's variables").

## Switching over, and rolling back

The move from Symfony to Go happens in place, without running both at once:

1. **Before**: the new database, the keys and the Go configuration ready; the Go dispatcher uses the same Redis as the Symfony one, under another prefix (`state.key_prefix`), so that the Symfony keys stay. Also take a reference measurement of the Symfony dispatcher (the latency at the ingress, the volume of sign-ins, the load on Hydra): the Go dispatcher is compared against it afterwards.
2. **The Job** with the Go image: `migrate`, `bootstrap -dry-run` read over, `bootstrap`.
3. **The import of the accounts and clients**: by `bootstrap`, in the Job, with `store.symfony_import_dsn` ("Importing from the Symfony dispatcher").
4. **The deployment**: the same Deployment, Service and Ingress, without renaming them (a renamed object is an object deleted and recreated, which complicates the rollback). The image, the port (8080), the probes, the configuration and the secrets change, and the Ingress removes the prefix if the Symfony dispatcher kept it. With `strategy: Recreate` this one time: a few seconds of outage, and never both versions on the traffic at the same time. Outside peak hours.
5. **A window of a few weeks**: the login apps stay on the emulated API's v1 paths, Hydra stays on its version; the Symfony database, image, configuration and secrets are kept.
6. **If something goes wrong**: redeploy the previous version (the revert of the change). What was changed in the Go admin during the window is not carried over to the Symfony dispatcher.

What users see: those in the middle of a sign-in start over; those who had a session sign in again once (the Go dispatcher does not have its skip memory yet). On rollback, the same.

## Upgrading

- **The Job before the Deployment**, at each version: a version's migrations only add (a column, a table); what they remove is removed only at the next version. An instance of the previous version therefore runs without fault on the migrated database, during the deployment.
- **Going back to the previous version**: redeploying the previous image is enough, since it runs on the migrated database. Undoing the migrations as well is optional, and loses what they had added. To do it, `hydra-dispatcher migrate down` with the image being removed, before redeploying the other: only it knows its migrations. Each call undoes a single one, to repeat if the version brings several; in a terminal, it names the migration and asks for confirmation, unless `-yes`.
- **Checking a seed before applying it**: `hydra-dispatcher config diff` says what `bootstrap -force` would change, read-only (exit code 0 nothing, 1 changes, 2 an error).

## After the switchover

- Move the login apps to the emulated API's v2 paths. The dispatcher serves the emulated API under two sets of paths, on the same base URL:
  - v1, those of Hydra 1 that the Symfony dispatcher served, and that apps configured for it call: `/oauth2/auth/requests/login?login_challenge=…`, `/oauth2/auth/requests/login/accept`, and the same for `consent` and `logout`;
  - v2, those of Hydra 2's admin API, the same under `/admin`: `/admin/oauth2/auth/requests/login?login_challenge=…`, etc.

  The move changes only each app's configuration, not its base URL. For the apps that have the setting (hydra-sql-go, hydra-oidc-go, hydra-charter), `HYDRA_API_PATH_PREFIX` goes from `""` to `/admin`, its default. hydra-passwordless has its v1 paths hard-coded: it stays on v1 until it has this setting. This is done after the window and not at the switchover, because the Symfony dispatcher serves only the v1 paths: an app moved to v2 would break the rollback. The v1 paths remain served until version 2.0 of the dispatcher (`emulated_api.legacy_v1_paths`); the log reports the first v1 call from each address (`emulated.legacy_path`), which tells which apps remain to move.
- Upgrade Hydra to 2.2. This is the point of no return: the Symfony dispatcher refuses Hydra 2.2's challenges. First set `hydra.version: "2.2"` and `hydra.system_secrets` in the dispatcher's configuration: 2.1's challenges then go through the fallback, without errors, and decryption kicks in by itself with the first 2.2 challenges. More generally, as long as `hydra.version` does not follow Hydra's version, the challenges go through the fallback: more calls to Hydra, but nothing breaks.
- Delete the Symfony database, image, configuration and secrets; give the Deployment back its usual strategy.

## Who to notify

- **Users**: the outage, and a new sign-in for those who had a session.
- **Integrators of the admin API**: their tokens must be requested again after the switchover; the API and its scopes do not change.
- **The login app teams**: nothing to change at the switchover; after the window, the move to the v2 paths (`HYDRA_API_PATH_PREFIX=/admin`, see "After the switchover").
