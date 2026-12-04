FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /workspace/services/scanner
ENV GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
COPY packages/crypto-registry /workspace/packages/crypto-registry
COPY services/scanner/go.mod ./
COPY services/scanner/cmd ./cmd
COPY services/scanner/internal ./internal
RUN --network=none go build -trimpath -o /quantumguard ./cmd/quantumguard

FROM scratch
COPY --from=build /quantumguard /quantumguard
USER 65532:65532
ENTRYPOINT ["/quantumguard"]
