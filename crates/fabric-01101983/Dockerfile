FROM rust:1.83-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --manifest-path crates/fabric-01101983/Cargo.toml
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 fabric
COPY --from=build /src/target/release/fabric-01101983 /usr/local/bin/fabric-01101983
USER 10001:10001
EXPOSE 8080/tcp 9443/udp
ENTRYPOINT ["/usr/local/bin/fabric-01101983"]
