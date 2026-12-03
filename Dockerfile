# syntax=docker/dockerfile:1
FROM alpine:3.20 AS builder

ARG ENABLE_TLS=ON
ARG VERSION=2.0.0-cpp

RUN apk add --no-cache \
    g++ \
    cmake \
    ninja \
    linux-headers \
    openssl-dev \
    openssl-libs-static

WORKDIR /src
COPY . /src

RUN cmake -S /src -B /build -G Ninja \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DIPPEEK_ENABLE_TLS=${ENABLE_TLS} \
    -DIPPEEK_BUILD_TESTS=OFF \
    -DIPPEEK_VERSION_STRING="${VERSION}" && \
    cmake --build /build --target ippeek && \
    strip /build/ippeek

FROM alpine:3.20
RUN apk add --no-cache ca-certificates libstdc++ libssl3 libcrypto3 && \
    addgroup -S ippeek && adduser -S -G ippeek ippeek

COPY --from=builder /build/ippeek /usr/local/bin/ippeek
USER ippeek
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ippeek"]
