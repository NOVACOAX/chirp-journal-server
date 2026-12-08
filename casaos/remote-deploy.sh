#!/bin/sh
# The server half of casaos/deploy.sh: runs on the CasaOS server from the
# synced checkout. Usage: remote-deploy.sh <mode> <signup code>
#
# Every update checks the database schema first. When the new build migrates
# it, this backs up the live database, migrates a copy with the new build and
# stops unless the copy comes out at the new version with the same rows. The
# server migrates the live database itself when it starts.
set -eu
MODE=$1
CODE=${2:-}
cd "$(dirname "$0")/.."

APP_DIR=/DATA/AppData/chirp-journal
DATA=$APP_DIR/data
BACKUPS=$APP_DIR/backups
TEST_DIR=$APP_DIR/migrate-test

docker build -q -t chirp-journal-server:local . >/dev/null
IMG=$(docker image inspect chirp-journal-server:local -f '{{.Id}}')

# ── Database migration check ────────────────────────────────────────────────
# * The image has no shell or sqlite3, so a small helper image reads the DB.
if ! docker image inspect chirp-sqlite:local >/dev/null 2>&1; then
  printf 'FROM alpine:3.22\nRUN apk add --no-cache sqlite\n' |
    docker build -q -t chirp-sqlite:local - >/dev/null
fi
# sq <dir> <sql>: runs sql on <dir>/chirp.db.
sq() { docker run --rm -v "$1":/d chirp-sqlite:local sqlite3 /d/chirp.db "$2"; }
counts() { sq "$1" 'SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM records), (SELECT count(*) FROM media), (SELECT count(*) FROM api_keys);'; }

TARGET=$(sed -n 's/.*PRAGMA user_version = \([0-9]*\);.*/\1/p' lib/src/store.dart | sort -n | tail -1)
[ -n "$TARGET" ] || { echo 'Could not find the schema version in lib/src/store.dart' >&2; exit 1; }

if [ -f "$DATA/chirp.db" ]; then
  LIVE=$(sq "$DATA" 'PRAGMA user_version;')
  if [ "$LIVE" -gt "$TARGET" ]; then
    echo "STOPPED: the live database is schema v$LIVE, newer than this build (v$TARGET)." >&2
    exit 1
  elif [ "$LIVE" -lt "$TARGET" ]; then
    echo "Database migration needed: schema v$LIVE -> v$TARGET"
    mkdir -p "$HOME/.cache"
    docker run --rm -v "$APP_DIR":/a chirp-sqlite:local sh -c "mkdir -p /a/backups"
    BACKUP=chirp-$(date +%Y%m%d-%H%M%S)-v$LIVE.db
    # * .backup is safe while the server is running.
    docker run --rm -v "$DATA":/d -v "$BACKUPS":/b chirp-sqlite:local \
      sqlite3 /d/chirp.db ".backup /b/$BACKUP"
    echo "Backed up to $BACKUPS/$BACKUP"
    BEFORE=$(docker run --rm -v "$BACKUPS":/b chirp-sqlite:local \
      sqlite3 "/b/$BACKUP" 'SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM records), (SELECT count(*) FROM media), (SELECT count(*) FROM api_keys);')

    # Migrate a copy with the new build, offline.
    docker rm -f chirp-journal-migrate-test >/dev/null 2>&1 || true
    docker run --rm -v "$APP_DIR":/a chirp-sqlite:local sh -c \
      "rm -rf /a/migrate-test && mkdir /a/migrate-test && cp /a/backups/$BACKUP /a/migrate-test/chirp.db && chown -R 10001:10001 /a/migrate-test"
    docker run -d --name chirp-journal-migrate-test --network none \
      --health-interval 2s -v "$TEST_DIR":/data "$IMG" >/dev/null
    STATE=
    for i in $(seq 1 30); do
      STATE=$(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' chirp-journal-migrate-test)
      case "$STATE" in "running healthy" | exited* | dead*) break ;; esac
      sleep 2
    done
    TEST_LOGS=$(docker logs chirp-journal-migrate-test 2>&1 | tail -20)
    docker rm -f chirp-journal-migrate-test >/dev/null
    TESTED=$(sq "$TEST_DIR" 'PRAGMA user_version;')
    AFTER=$(counts "$TEST_DIR")
    docker run --rm -v "$APP_DIR":/a chirp-sqlite:local rm -rf /a/migrate-test
    if [ "$STATE" != "running healthy" ] || [ "$TESTED" != "$TARGET" ] || [ "$AFTER" != "$BEFORE" ]; then
      echo "STOPPED: migrating a copy failed (server: $STATE, schema v$TESTED, rows $BEFORE -> $AFTER)." >&2
      echo "$TEST_LOGS" >&2
      echo 'The live server and database are unchanged.' >&2
      exit 1
    fi
    echo "Migration tested on a copy: v$LIVE -> v$TESTED, rows (users|records|media|keys) $BEFORE unchanged"
  else
    echo "Database: schema v$LIVE, no migration needed"
  fi
fi

# ── Install or update the CasaOS app ────────────────────────────────────────
# * `apply` only recreates containers when the app file changes, so the image
# * id goes into it.
STAMPED=$HOME/.cache/chirp-journal.yml
mkdir -p "$HOME/.cache"
sed -e 's|image: ghcr.io/novacoax/chirp-journal-server:latest|image: chirp-journal-server:local\n    pull_policy: never|' \
  -e "s|CHIRP_MODE: single|CHIRP_MODE: $MODE|" \
  -e "s|CHIRP_SIGNUP_CODE: \"\"|CHIRP_SIGNUP_CODE: \"$CODE\"|" \
  -e "s|CHIRP_TRUST_PROXY: \"false\"|CHIRP_TRUST_PROXY: \"false\"\n      BUILD_ID: $IMG|" \
  casaos/chirp-journal.yml >"$STAMPED"
if casaos-cli app-management list apps 2>/dev/null | grep -q '^chirp-journal '; then
  casaos-cli app-management apply chirp-journal --file "$STAMPED"
else
  casaos-cli app-management install --file "$STAMPED"
fi

for i in $(seq 1 60); do
  [ "$(docker inspect -f '{{.Image}} {{.State.Status}}' chirp-journal 2>/dev/null)" = "$IMG running" ] && break
  sleep 3
done
if [ "$(docker inspect -f '{{.Image}}' chirp-journal 2>/dev/null)" != "$IMG" ]; then
  echo 'DEPLOY FAILED: CasaOS did not start the new image' >&2
  exit 1
fi
PORT=$(docker port chirp-journal 8080/tcp | head -1 | sed 's/.*://')
for i in $(seq 1 20); do curl -sf "localhost:$PORT/healthz" >/dev/null && break; sleep 2; done
curl -sf "localhost:$PORT/v1/info" && echo

if [ -f "$DATA/chirp.db" ]; then
  NOW=$(sq "$DATA" 'PRAGMA user_version;')
  if [ "$NOW" != "$TARGET" ]; then
    echo "DEPLOY FAILED: the live database is schema v$NOW, expected v$TARGET" >&2
    exit 1
  fi
  echo "Database: schema v$NOW, rows (users|records|media|keys) $(counts "$DATA")"
fi
echo "chirp-journal running $(echo "$IMG" | cut -c8-19) on port $PORT"
