{
  pkgs,
  lib,
  config,
  inputs,
  ...
}:

# A local environment without docker (devenv up): Go, Postgres, Redis, a Hydra
# of nixpkgs, the dispatcher of examples/devenv/dispatcher.yaml, a login app
# that signs in as a user picked from a list, examples/userpick-app, and
# oidc-test-client, the client in front of Hydra. The whole stack, with the
# real login apps, stays hydra-dev's.
let
  # devenv takes the next free port when one is taken: the resolved ones.
  pgPort = toString config.processes.postgres.ports.main.value;
  redisPort = toString config.processes.redis.ports.main.value;
  hydraPublicPort = toString config.processes.hydra.ports.public.value;
  hydraAdminPort = toString config.processes.hydra.ports.admin.value;
  httpPort = toString config.processes.dispatcher.ports.http.value;
  userpickPort = toString config.processes.userpick.ports.http.value;
  clientPort = toString config.processes.oidc-client.ports.http.value;
  clientURL = "http://localhost:${clientPort}";

  # devenv's own process manager by default; process-compose, for its TUI,
  # when devenv.local.nix (untracked) holds
  #   { process.manager.implementation = "process-compose"; }
  processCompose = config.process.manager.implementation == "process-compose";
  managerHelp = lib.concatStringsSep "\n  " (
    if processCompose then
      [
        "devenv up                            starts Postgres, Redis, Hydra, the dispatcher, userpick and the client, in process-compose's TUI"
        "devenv up -d                         the same in the background; process-compose attach opens its TUI"
        "process-compose process list|logs|restart <name>, process-compose down"
      ]
    else
      [
        "devenv up                            starts Postgres, Redis, Hydra, the dispatcher, userpick and the client, in devenv's TUI"
        "devenv up -d                         the same in the background; devenv processes attach shows them"
        "devenv processes list|logs|restart <name>, devenv processes down"
      ]
  );

  # Its tag in devenv.yaml; no dependency to vendor.
  oidc-test-client = pkgs.buildGoModule {
    pname = "oidc-test-client";
    version = "1.2.0";
    src = inputs.oidc-test-client;
    vendorHash = null;
    subPackages = [ "cmd" ];
    env.CGO_ENABLED = 0;
    postInstall = "mv $out/bin/cmd $out/bin/oidc-test-client";
  };

  dsn = db: "postgres://dispatcher:dispatcher@127.0.0.1:${pgPort}/${db}?sslmode=disable";

  # The toolchain directive of go.mod, which the CI builds with: nixpkgs' go
  # only fetches it.
  goToolchain = lib.removePrefix "toolchain " (
    lib.findFirst (lib.hasPrefix "toolchain ") "toolchain auto" (
      lib.splitString "\n" (builtins.readFile ./go.mod)
    )
  );
in
{
  packages = [
    pkgs.git
    pkgs.curl
    pkgs.jq
    pkgs.ory-hydra
  ];

  languages.go.enable = true;
  env.GOTOOLCHAIN = lib.mkForce goToolchain;

  # The major of production, built with ICU as the integration tests need. The
  # role may create databases, as those tests do.
  services.postgres = {
    enable = true;
    package = pkgs.postgresql_17;
    listen_addresses = "127.0.0.1";
    port = 55432;
    initialScript = ''
      CREATE ROLE dispatcher WITH LOGIN SUPERUSER PASSWORD 'dispatcher';
      CREATE DATABASE dispatcher OWNER dispatcher;
    '';
  };

  services.redis = {
    enable = true;
    bind = "127.0.0.1";
    port = 56379;
  };

  # The configuration and the ports are given to the dispatcher alone: tests
  # read DISPATCHER_CONFIG. Built then run rather than go run, whose child
  # outlives it a moment when devenv stops it.
  scripts.dispatcher.exec = ''
    set -e
    cd "$DEVENV_ROOT"
    go build -o "$DEVENV_STATE/bin/hydra-dispatcher" ./cmd/hydra-dispatcher
    DISPATCHER_CONFIG="$DEVENV_ROOT/examples/devenv/dispatcher.yaml" \
    DEVENV_DISPATCHER_PORT=${httpPort} DEVENV_PG_PORT=${pgPort} DEVENV_REDIS_PORT=${redisPort} \
    DEVENV_HYDRA_ADMIN_PORT=${hydraAdminPort} DEVENV_USERPICK_PORT=${userpickPort} \
      exec "$DEVENV_STATE/bin/hydra-dispatcher" "$@"
  '';

  scripts.dispatcher-admin.exec = ''
    dispatcher bootstrap -create-admin admin -password-file "$DEVENV_ROOT/examples/devenv/admin-password"
  '';

  scripts.apitest.exec = ''
    cd "$DEVENV_ROOT"
    BASE_URL=http://localhost:${httpPort} exec tests/apiTest.sh
  '';

  # The static checks of the CI (.github/workflows/test.yaml).
  scripts.check.exec = ''
    set -eu
    cd "$DEVENV_ROOT"
    go mod tidy -diff
    go build ./...
    out=$(go fmt ./...); test -z "$out" || { echo "$out"; exit 1; }
    go vet ./... && go vet -tags integration ./...
    go tool staticcheck ./... && go tool staticcheck -tags integration ./...
    go tool govulncheck ./...
    go test -race ./...
  '';

  # The integration tests of the CI, against the Postgres and Redis of devenv
  # up. Given here rather than in env: serve reads DATABASE_URL as the
  # Symfony variable.
  scripts.test-integration.exec = ''
    cd "$DEVENV_ROOT"
    DATABASE_URL='${dsn "postgres"}' REDIS_URLS='redis://127.0.0.1:${redisPort}/0' \
      exec go test -race -tags integration ./internal/store/... ./internal/state/... ./internal/admin/... ./cmd/... ./tools/symfonyimport/... "$@"
  '';

  # Its database created at its first start, on a Postgres initialised before.
  processes.hydra = {
    exec = ''
      export PGPASSWORD=dispatcher
      psql -h 127.0.0.1 -p ${pgPort} -U dispatcher -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'hydra'" | grep -q 1 ||
        psql -h 127.0.0.1 -p ${pgPort} -U dispatcher -d postgres -c 'CREATE DATABASE hydra'
      export DSN='${dsn "hydra"}'
      hydra migrate sql up -e --yes
      export SERVE_PUBLIC_HOST=127.0.0.1 SERVE_PUBLIC_PORT=${hydraPublicPort}
      export SERVE_ADMIN_HOST=127.0.0.1 SERVE_ADMIN_PORT=${hydraAdminPort}
      export URLS_SELF_ISSUER=http://127.0.0.1:${hydraPublicPort}
      export URLS_LOGIN=http://localhost:${httpPort}/
      export URLS_CONSENT=http://localhost:${httpPort}/consent
      export URLS_LOGOUT=http://localhost:${httpPort}/logout
      export URLS_POST_LOGOUT_REDIRECT=${clientURL}/
      export SECRETS_SYSTEM=devenvSystemSecretNeverInProduction
      exec hydra serve all --dev --sqa-opt-out
    '';
    ports.public.allocate = 4444;
    ports.admin.allocate = 4445;
    after = [ "devenv:processes:postgres" ];
    ready.http.get = {
      port = config.processes.hydra.ports.admin.value;
      path = "/health/ready";
    };
  };

  processes.dispatcher = {
    exec = "dispatcher serve";
    ports.http.allocate = 58080;
    after = lib.mkIf (!processCompose) [
      "devenv:processes:postgres"
      "devenv:processes:redis"
      "devenv:processes:hydra"
    ];
    # Under process-compose, its depends_on rather than after: with watch,
    # devenv's task runner would start them a second time ("process postgres
    # is already managed").
    process-compose.depends_on = lib.mkIf processCompose {
      postgres.condition = "process_healthy";
      redis.condition = "process_healthy";
      hydra.condition = "process_healthy";
    };
    # Built first.
    ready.http.get = {
      port = config.processes.dispatcher.ports.http.value;
      path = "/health";
    };
    # Built and started again on a change of its code, its pages (embedded) or
    # its seed, which it writes again at its start.
    watch = {
      paths = [
        ./cmd
        ./internal
        ./web
        ./go.mod
        ./go.sum
        ./examples/devenv/dispatcher.yaml
      ];
      ignore = [
        "*_test.go"
        "testdata"
      ];
    };
  };

  # Hydra's client devenv, written again at each start: its redirect URIs
  # follow the port.
  processes.oidc-client = {
    exec = ''
      set -eu
      admin=http://127.0.0.1:${hydraAdminPort}
      set -- --format json --name devenv --secret devenv \
        --grant-type authorization_code,refresh_token --response-type code \
        --scope openid,offline,offline_access,email,profile \
        --redirect-uri ${clientURL}/auth/callback --post-logout-callback ${clientURL}/
      hydra update client devenv -e "$admin" "$@" >/dev/null 2>&1 ||
        hydra create client -e "$admin" --id devenv "$@" >/dev/null
      mkdir -p "$DEVENV_STATE/oidc-test-client"
      export PORT=${clientPort} CONFIG_FILE="$DEVENV_STATE/oidc-test-client/config.json"
      public=http://127.0.0.1:${hydraPublicPort}
      export OIDC_ISSUER_URL=$public OIDC_CLIENT_ID=devenv OIDC_CLIENT_SECRET=devenv
      export OIDC_AUTH_URL=$public/oauth2/auth OIDC_TOKEN_URL=$public/oauth2/token
      export OIDC_USERINFO_URL=$public/userinfo OIDC_JWKS_URI=$public/.well-known/jwks.json
      export OIDC_END_SESSION_URL=$public/oauth2/sessions/logout
      export OIDC_INTROSPECTION_URL=$admin/admin/oauth2/introspect
      export OIDC_REDIRECT_URI=${clientURL}/auth/callback OIDC_POST_LOGOUT_REDIRECT_URI=${clientURL}/
      exec ${oidc-test-client}/bin/oidc-test-client
    '';
    ports.http.allocate = 58100;
    after = [ "devenv:processes:hydra" ];
    ready.http.get = {
      port = config.processes.oidc-client.ports.http.value;
      path = "/";
    };
  };

  processes.userpick = {
    exec = ''
      set -e
      cd "$DEVENV_ROOT"
      go build -o "$DEVENV_STATE/bin/userpick-app" ./examples/userpick-app
      exec "$DEVENV_STATE/bin/userpick-app" -listen 127.0.0.1:${userpickPort} -admin-url http://127.0.0.1:${httpPort}
    '';
    ports.http.allocate = 58090;
    watch = {
      paths = [ ./examples/userpick-app ];
      ignore = [ "*_test.go" ];
    };
  };

  enterShell = ''
    if curl -sf -m 1 -o /dev/null http://localhost:${httpPort}/health; then
      state="running"
    else
      state="stopped, devenv up -d starts it"
    fi
    cat <<EOF

    hydra-dispatcher-go: devenv environment ($state)
      ${managerHelp}
      ${clientURL}               a sign-in from end to end (alice, bob or carol)
      http://localhost:${httpPort}/admin         the admin, after dispatcher-admin (examples/devenv/admin-password)
      check, test-integration, apitest     the tests (the last two with devenv up)
      The dispatcher and userpick restart on their own when their code changes.

    EOF
  '';

  enterTest = ''
    wait_for_port ${pgPort}
    wait_for_port ${redisPort}
    test-integration
  '';
}
