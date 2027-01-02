# The one image for every mode of the runner: worker (default), probe, triggers, agent, reaper.
#
#   docker build -t kineticflux-runner .
#   docker run --rm kineticflux-runner probe
#
# `--target package --output <folder>` writes the same files as a folder: the Linux archives of a
# release are made this way, so they are exactly what is in the image.

FROM rust:1.101-slim-bookworm AS build
ARG TARGETARCH
RUN apt-get update \
  && apt-get install -y --no-install-recommends curl g++ openssl \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Before the sources, so that a change in the code does not fetch the libraries again.
COPY tools/fetch-native.sh tools/
RUN ./tools/fetch-native.sh
COPY . .
# `target` is a cache that is gone after this step, so the result is packaged in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=target-${TARGETARCH} \
    cargo build --release --locked -p kf-worker -p kf-native-helper \
  && case "$(uname -m)" in aarch64) platform=linux-arm64 ;; *) platform=linux-x64 ;; esac \
  && ./tools/package.sh "$platform" target/release /package

FROM scratch AS package
COPY --from=build /package /

FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.title="KineticFlux runner" \
      org.opencontainers.image.source="https://github.com/redbricksoftware/kineticflux-runner" \
      org.opencontainers.image.licenses="Elastic-2.0"
# libstdc++ is for libvips and PDFium.
RUN apt-get update \
  && apt-get install -y --no-install-recommends libstdc++6 \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --gid 1000 runner \
  && useradd --uid 1000 --gid runner --no-create-home --shell /usr/sbin/nologin runner \
  && install -d -o runner -g runner /data
COPY --from=package / /app
WORKDIR /app
ENV WORKER_HEALTH_PORT=9090 \
    PROBE_HOST=0.0.0.0 \
    PROBE_PORT=8090 \
    TRIGGERS_HOST=0.0.0.0 \
    TRIGGERS_PORT=8091
USER runner
# worker, probe, triggers
EXPOSE 9090 8090 8091
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
  CMD ["/app/bin/kf-worker", "healthcheck"]
ENTRYPOINT ["/app/bin/kf-worker"]
CMD ["worker"]
