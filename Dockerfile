# syntax=docker/dockerfile:1

# ── Build ────────────────────────────────────────────────────────────────────
FROM dart:stable AS build
WORKDIR /src
COPY pubspec.yaml pubspec.lock ./
RUN dart pub get
COPY . .
# * `dart build cli` also bundles SQLite (package:sqlite3 build hook), so the
# * runtime image needs no system SQLite.
RUN dart pub get --offline \
 && dart build cli -t bin/server.dart -o build \
 && mkdir -p /empty-data

# ── Run ──────────────────────────────────────────────────────────────────────
# Only what the AOT binary needs: the Dart image's /runtime (libc, certs) plus
# the bundle.
FROM scratch
COPY --from=build /runtime/ /
COPY --from=build /src/build/bundle /app
COPY --from=build /src/web /app/web
COPY --from=build --chown=10001:10001 /empty-data /data

USER 10001:10001
ENV CHIRP_DATA_DIR=/data \
    CHIRP_PORT=8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/bin/server", "healthcheck"]
ENTRYPOINT ["/app/bin/server"]
