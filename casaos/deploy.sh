#!/bin/sh
# Build this checkout on a CasaOS server and install or update the Chirp Journal
# app there, instead of pulling the published image. Run from the repo root:
#
#   HOST=<ssh name of the CasaOS server> ./casaos/deploy.sh
#
# * Updates go through `casaos-cli … apply`: recreating the container with
# * plain `docker compose` strips CasaOS's labels and the app loses its tile.
# * casaos/remote-deploy.sh does the work on the server, including checking
# * for and testing a database migration before every update.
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

ssh "$HOST" "sh $SRC/casaos/remote-deploy.sh $MODE '$CODE'"
