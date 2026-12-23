# Optional. The release binary runs fine without Docker.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations migrations
COPY src src
RUN cargo build --release --locked && mkdir /data

FROM scratch
COPY --from=build /src/target/release/maillet /maillet
COPY --from=build --chown=10001:10001 /data /data
USER 10001
ENV MAILLET_DATABASE=/data/maillet.db
VOLUME /data
EXPOSE 8080 2525
ENTRYPOINT ["/maillet"]
CMD ["--config", "/etc/maillet/maillet.toml"]
