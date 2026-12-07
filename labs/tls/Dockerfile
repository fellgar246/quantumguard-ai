FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /workspace/services/scanner
ENV GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
ARG TARGETOS
ARG TARGETARCH
COPY services/scanner/go.mod ./
COPY services/scanner/internal/tlscontract ./internal/tlscontract
COPY services/scanner/internal/tlsprobe ./internal/tlsprobe
RUN --network=none test "$(go env GOVERSION)" = go1.26.11 && \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go test -trimpath -c -o /tlscontract.test ./internal/tlscontract

FROM alpine/openssl:3.5.10@sha256:397a274428e17bcddd5c4b3a9d8d7ae8c37fe478ccba90456c4e2354153f86b0
LABEL org.opencontainers.image.title="QuantumGuard synthetic TLS lab"
ENV QG_TEST_OPENSSL=/usr/bin/openssl
RUN --network=none openssl version | grep -q '^OpenSSL 3\.5\.10 '
COPY --from=build /usr/local/go/LICENSE /usr/share/doc/quantumguard-tls/go-LICENSE
COPY --from=build /tlscontract.test /usr/local/bin/tlscontract.test
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/tlscontract.test", "-test.v", "-test.timeout=45s", "-test.run", "^(TestLoopbackEvidence|TestOpenSSLLoopbackInteroperability|TestVerifiedHandshakeWithoutGroupEvidence)$"]
CMD []
