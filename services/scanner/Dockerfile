FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS python-runtime
RUN --network=none set -eu; \
    mkdir /parser-runtime; \
    ldd /usr/local/bin/python3.12 /usr/local/lib/python3.12/lib-dynload/resource*.so \
        /usr/local/lib/python3.12/lib-dynload/binascii*.so > /tmp/parser-libraries; \
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\/[^:]+$/ {print $1}' /tmp/parser-libraries | sort -u > /tmp/parser-paths; \
    while IFS= read -r library; do cp -L --parents "$library" /parser-runtime; done < /tmp/parser-paths; \
    for library in /lib/*-linux-gnu/libdl.so.2 /lib/*-linux-gnu/libpthread.so.0 /lib/*-linux-gnu/librt.so.1; do \
        cp -L --parents "$library" /parser-runtime; \
    done; \
    cp -L --parents /usr/local/bin/python3.12 /parser-runtime; \
    cp -a --parents /usr/local/lib/python3.12 /parser-runtime; \
    cp --parents /usr/share/doc/libc6/copyright /usr/share/doc/zlib1g/copyright /parser-runtime; \
    rm -rf /parser-runtime/usr/local/lib/python3.12/site-packages /parser-runtime/usr/local/lib/python3.12/ensurepip; \
    test -f /parser-runtime/usr/local/lib/python3.12/LICENSE.txt

FROM node:24.23.0-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS node-runtime
WORKDIR /parser
COPY services/scanner/build/package.json services/scanner/build/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
RUN --network=none set -eu; \
    mkdir -p /node-runtime/opt/quantumguard /node-runtime/usr/share/doc/quantumguard-node; \
    ldd /usr/local/bin/node > /tmp/node-libraries; \
    awk '$2 == "=>" && $1 ~ /^lib(gcc_s|stdc\+\+)\.so/ && $3 ~ /^\// {print $3}' /tmp/node-libraries > /tmp/node-paths; \
    while IFS= read -r library; do cp -L --parents "$library" /node-runtime; done < /tmp/node-paths; \
    cp --parents /usr/local/bin/node /usr/share/doc/libgcc-s1/copyright /usr/share/doc/libstdc++6/copyright /node-runtime; \
    cp /usr/local/LICENSE /node-runtime/usr/share/doc/quantumguard-node/LICENSE; \
    cp node_modules/typescript/LICENSE.txt node_modules/typescript/ThirdPartyNoticeText.txt /node-runtime/opt/quantumguard/; \
    cp node_modules/typescript/lib/typescript.js /node-runtime/opt/quantumguard/

FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS tools
WORKDIR /workspace/services/scanner
ENV GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
COPY --from=python-runtime /parser-runtime/usr/local/ /usr/local/
COPY --from=node-runtime /node-runtime/usr/local/ /usr/local/
COPY --from=node-runtime /node-runtime/opt/ /opt/

FROM tools AS build
COPY packages/crypto-registry /workspace/packages/crypto-registry
COPY services/scanner/go.mod ./
COPY services/scanner/cmd ./cmd
COPY services/scanner/internal ./internal
RUN --network=none go build -trimpath -o /quantumguard ./cmd/quantumguard

FROM scratch AS runtime
COPY --from=python-runtime /parser-runtime/ /
COPY --from=node-runtime /node-runtime/ /
COPY --from=build /quantumguard /quantumguard
USER 65532:65532
ENTRYPOINT ["/quantumguard"]

FROM runtime AS dispatch-fixture
COPY labs/legacy-go-app/ /snapshot/

FROM runtime AS python-dispatch-fixture
COPY labs/legacy-python-app/ /snapshot/

# A trusted operator renders the reviewed lab patch and passes the tree as the
# named "snapshot" build context. The runner verifies its digest before scanning.
FROM runtime AS remediation-fixture
COPY --from=snapshot / /snapshot/

FROM runtime AS production
