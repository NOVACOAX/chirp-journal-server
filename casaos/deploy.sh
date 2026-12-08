#!/bin/sh
# Build this checkout on a CasaOS server and install or update the Chirp Journal
# app there, instead of pulling the published image. Run from the repo root:
#
#   HOST=<ssh name of the CasaOS server> ./casaos/deploy.sh
#
# * Updates go through `casaos-cli … apply`: recreating the container with
# * plain `docker compose` strips CasaOS's labels and the app loses its tile.
# * `apply` only recreates containers when the app file changes, so each build
# * stamps its image id into the file.
set -eu
[ -f casaos/.env ] && . ./casaos/.env
if [ -z "${HOST:-}" ]; then
  echo 'Set HOST to the ssh name of the CasaOS server (or put HOST=... in casaos/.env)' >&2
  exit 1
fi
# * CHIRP_MODE and CHIRP_SIGNUP_CODE (in casaos/.env) override the app file's
# * defaults; otherwise every deploy puts the app back to single mode.
MODE=${CHIRP_MODE:-single}
CODE=${CHIRP_SIGNUP_CODE:-}
case "$MODE" in single | multi) ;; *) echo 'CHIRP_MODE must be single or multi' >&2; exit 1 ;; esac
case "$CODE" in *[!A-Za-z0-9._-]*) echo 'CHIRP_SIGNUP_CODE may only use letters, digits, . _ -' >&2; exit 1 ;; esac
SRC='~/chirp-journal-server-src'

rsync -a --delete --exclude .git --exclude .dart_tool --exclude build \
  --exclude data --exclude .env --exclude casaos/.env --exclude .DS_Store \
  ./ "$HOST:$SRC/"

ssh "$HOST" "set -e
  cd $SRC
  docker build -q -t chirp-journal-server:local . >/dev/null
  IMG=\$(docker image inspect chirp-journal-server:local -f '{{.Id}}')
  STAMPED=\$HOME/.cache/chirp-journal.yml
  mkdir -p \$HOME/.cache
  sed -e 's|image: ghcr.io/novacoax/chirp-journal-server:latest|image: chirp-journal-server:local\n    pull_policy: never|' \
      -e 's|CHIRP_MODE: single|CHIRP_MODE: $MODE|' \
      -e 's|CHIRP_SIGNUP_CODE: \"\"|CHIRP_SIGNUP_CODE: \"$CODE\"|' \
      -e \"s|CHIRP_TRUST_PROXY: \\\"false\\\"|CHIRP_TRUST_PROXY: \\\"false\\\"\n      BUILD_ID: \$IMG|\" \
      casaos/chirp-journal.yml > \$STAMPED
  if casaos-cli app-management list apps 2>/dev/null | grep -q '^chirp-journal '; then
    casaos-cli app-management apply chirp-journal --file \$STAMPED
  else
    casaos-cli app-management install --file \$STAMPED
  fi
  for i in \$(seq 1 60); do
    [ \"\$(docker inspect -f '{{.Image}} {{.State.Status}}' chirp-journal 2>/dev/null)\" = \"\$IMG running\" ] && break
    sleep 3
  done
  if [ \"\$(docker inspect -f '{{.Image}}' chirp-journal 2>/dev/null)\" != \"\$IMG\" ]; then
    echo 'DEPLOY FAILED: CasaOS did not start the new image' >&2
    exit 1
  fi
  PORT=\$(docker port chirp-journal 8080/tcp | head -1 | sed 's/.*://')
  for i in \$(seq 1 20); do curl -sf localhost:\$PORT/healthz >/dev/null && break; sleep 2; done
  curl -sf localhost:\$PORT/v1/info && echo
  echo \"chirp-journal running \$(echo \$IMG | cut -c8-19) on port \$PORT\""
