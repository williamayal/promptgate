# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS build
WORKDIR /src
# Cache dependencies separately from sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked --bin promptgate-server \
    && rm -rf src
COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked --bin promptgate-server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/promptgate-server /usr/local/bin/promptgate-server
ENV PROMPTGATE_ADDR=0.0.0.0:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/promptgate-server"]
