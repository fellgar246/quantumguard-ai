FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS python-runtime
RUN --network=none set -eu; \
    mkdir /parser-runtime; \
    ldd /usr/local/bin/python3.12 /usr/local/lib/python3.12/lib-dynload/resource*.so \
        /usr/local/lib/python3.12/lib-dynload/binascii*.so > /tmp/parser-libraries; \
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\/[^:]+$/ {print $1}' /tmp/parser-libraries | sort -u > /tmp/parser-paths; \
    while IFS= read -r library; do cp -L --parents "$library" /parser-runtime; done < /tmp/parser-paths; \
    cp -L --parents /usr/local/bin/python3.12 /parser-runtime; \
    cp -a --parents /usr/local/lib/python3.12 /parser-runtime; \
    cp --parents /usr/share/doc/libc6/copyright /usr/share/doc/zlib1g/copyright /parser-runtime; \
    rm -rf /parser-runtime/usr/local/lib/python3.12/site-packages /parser-runtime/usr/local/lib/python3.12/ensurepip; \
    test -f /parser-runtime/usr/local/lib/python3.12/LICENSE.txt

FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS tools
WORKDIR /workspace/services/scanner
ENV GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
COPY --from=python-runtime /parser-runtime/usr/local/ /usr/local/

FROM tools AS build
COPY packages/crypto-registry /workspace/packages/crypto-registry
COPY services/scanner/go.mod ./
COPY services/scanner/cmd ./cmd
COPY services/scanner/internal ./internal
RUN --network=none go build -trimpath -o /quantumguard ./cmd/quantumguard

FROM scratch
COPY --from=python-runtime /parser-runtime/ /
COPY --from=build /quantumguard /quantumguard
USER 65532:65532
ENTRYPOINT ["/quantumguard"]
