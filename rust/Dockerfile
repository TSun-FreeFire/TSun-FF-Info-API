FROM rust:1-slim AS build
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/tsun-ff-info /usr/local/bin/tsun-ff-info
ENV PORT=8080
EXPOSE 8080
CMD ["tsun-ff-info"]
