# --- build stage ---
# Images pinned by digest, bumped by Renovate. This one sets GOTOOLCHAIN=local:
# keep its Go version that of the toolchain directive of go.mod.
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
# Cache mounts: the build fetches only the modules it compiles, not the tools
# of go.mod, and keeps them across go.mod changes.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/hydra-dispatcher ./cmd/hydra-dispatcher

# --- runtime stage ---
# Alpine, for the webhooks run as local programs: a shell (busybox) and jq, as
# the Symfony image had. Its packages, tini and jq included, are in the SBOM and
# scanned by Trivy. tini is the init of the image, PID 1, which reaps what a
# local program of the webhooks leaves behind; the dispatcher does not (Q86).
# tzdata, for TZ in those programs. apk upgrade takes the fixes Alpine
# published since the base image: Trivy fails the CI on a vulnerability with a
# fix, and the base image lags behind. Then what the image does not run goes:
# apk, OpenSSL (the binary has its own TLS, and its own authorities with
# webhooks.ca_file), zlib, scanelf, musl-utils; the database of apk stays, which
# Trivy and the SBOM read. The user is distroless's nonroot, uid and gid 65532,
# those of the images up to 1.2: files mounted for it keep their rights.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS rootfs
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates-bundle jq tini tzdata \
 && addgroup -S -g 65532 nonroot \
 && adduser -S -D -H -u 65532 -G nonroot -h /home/nonroot -s /sbin/nologin nonroot \
 && ln -s /sbin/tini /tini \
 && apk del --no-cache apk-tools libapk ssl_client libssl3 libcrypto3 zlib scanelf musl-utils \
 && rm -rf /etc/apk/cache /var/cache/apk /usr/share/apk

# One layer: what apk del removed is not shipped in that of the base image. No
# package manager: an image built from this one copies a tool in (COPY --from).
# The binary probes itself for HEALTHCHECK, on the server.listen serve uses.
# Give the configuration file by DISPATCHER_CONFIG, which both read, rather
# than by "serve -config".
FROM scratch
COPY --from=rootfs / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=build /out/hydra-dispatcher /hydra-dispatcher
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s CMD ["/hydra-dispatcher", "healthcheck"]
# tini runs the dispatcher, forwards it the signals and reaps the orphans; an image
# built from this one without it takes docker run --init, or init: true in compose.
ENTRYPOINT ["/tini", "--", "/hydra-dispatcher"]
CMD ["serve"]
