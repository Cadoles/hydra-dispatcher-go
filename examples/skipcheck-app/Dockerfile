# The reference app of the pre-check (README.md), built by hydra-dev's
# compose.dispatcher-go.yaml with the repository root as context. Keep both
# stages in step with ../../Dockerfile: same images, same digests.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/skipcheck-app ./examples/skipcheck-app

FROM gcr.io/distroless/static:nonroot@sha256:18f4cc26c9ffa7f20a359298be7deadac5c607c8e03a02b8119f1a5fc2f82c99
COPY --from=build /out/skipcheck-app /skipcheck-app
EXPOSE 8090
USER nonroot:nonroot
ENTRYPOINT ["/skipcheck-app"]
