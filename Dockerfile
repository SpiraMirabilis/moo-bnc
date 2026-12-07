# Build mbnc from source and run it.
#   docker compose up -d        (see docker-compose.yml)
# Release images are built from prebuilt binaries by docker/Dockerfile.release.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p mbnc \
 && cp target/release/mbnc target/release/mbnc-cli /usr/local/bin/

FROM alpine:3
RUN apk add --no-cache tzdata ca-certificates && adduser -D -H -u 10001 mbnc && mkdir /data && chown mbnc:mbnc /data
COPY --from=build /usr/local/bin/mbnc /usr/local/bin/mbnc-cli /usr/local/bin/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
ENV MBNC_CONFIG=/data/mbnc.toml
USER mbnc
VOLUME /data
# 7777: mbnc protocol, 7778: telnet door for MUD clients
# 80 only answers Let's Encrypt challenges (MBNC_LETSENCRYPT_DOMAIN).
EXPOSE 7777 7778 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["run"]
