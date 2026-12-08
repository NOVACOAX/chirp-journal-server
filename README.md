# Chirp Journal server

Run your own sync server for [Chirp Journal](https://github.com/NOVACOAX/chirp-journal).
Your journal is end-to-end encrypted: this server stores it, but it can't
read it, and neither can anyone who gets hold of the server or its disk.

- One account per server, or many (`CHIRP_MODE`)
- No Google or Firebase services
- One small Docker image: the server plus SQLite, no other runtime
- Works alongside Google Drive sync, or instead of it
- A web page to manage your account, API keys and (for admins) users

## Run it

You need Docker and, to use it away from home, a domain name pointing at the
machine.

```sh
git clone https://github.com/NOVACOAX/chirp-journal-server.git
cd chirp-journal-server
cp .env.example .env        # then set CHIRP_DOMAIN
docker compose up -d
```

[Caddy](https://caddyserver.com) sits in front and gets an HTTPS certificate
for `CHIRP_DOMAIN` by itself. Ports 80 and 443 must be reachable.

On a home network, or behind a reverse proxy you already run, skip Caddy:

```sh
docker compose -f docker-compose.local.yml up -d   # http://<machine>:8080
```

Then in the app: **Settings → Sync → Your server**, enter the address, and
create your account.

### CasaOS

[`casaos/chirp-journal.yml`](casaos/chirp-journal.yml) is a CasaOS app: in
CasaOS, **App Store → Custom Install → Import**, paste the file and install.
It listens on port 8795 and keeps its data in
`/DATA/AppData/chirp-journal/data`.

The phone apps only connect over HTTPS, so put HTTPS in front of port 8795.
With [Tailscale](https://tailscale.com) on the server and your phone, run
this once on the server:

```sh
sudo tailscale serve --bg --https=10002 http://127.0.0.1:8795
```

and use `https://<server>.<tailnet>.ts.net:10002` as the address in the app.
A reverse proxy with a certificate (Nginx Proxy Manager, Caddy) works too.

To run your own build instead of the published image, `casaos/deploy.sh`
builds this checkout on the server over SSH and installs or updates the app:

```sh
HOST=<ssh name of the server> ./casaos/deploy.sh
```

`CHIRP_MODE` and `CHIRP_SIGNUP_CODE` can go in `casaos/.env` (with `HOST`);
otherwise each deploy sets the app back to single mode.

The server updates its database itself when it starts. Before each update,
the script compares the database's schema version with the new build's.
When the build would migrate it, the script backs the database up to
`/DATA/AppData/chirp-journal/backups/`, migrates a copy with the new build,
and stops, leaving the server as it was, unless the copy comes out at the
new version with the same accounts, entries, files and keys.

### Settings

| Variable | Default | |
|---|---|---|
| `CHIRP_MODE` | `single` | `single`: one account, sign-up closes after it. `multi`: many accounts. |
| `CHIRP_SIGNUP_CODE` | none | `multi` only: the code people need to sign up. Without it, anyone who can reach the server can sign up. Once an admin saves a sign-up setting on the web page, that wins. |
| `CHIRP_MAX_MEDIA_MB` | `2048` | Largest photo, video or voice note. |
| `CHIRP_TRUST_PROXY` | `false` | Read the client address from `X-Forwarded-For` (for rate limits). Only turn on behind a proxy. |
| `CHIRP_PORT` | `8080` | |
| `CHIRP_DATA_DIR` | `/data` | |
| `CHIRP_WEB_DIR` | `web` next to the server | Where the web page's files are. |

### The web page

Open the server's address in a browser (`https://<your server>/`) and sign
in with the same email and password as the app. Your password stays in the
browser: the page derives the same keys the app does.

- **Account**: signed-in phones and browsers (sign any of them out), phones
  that sync (forget ones you no longer use), change password, delete your
  account from the server. Each app install keeps one session, so a phone
  shows at most twice: once for the app and once for a debug build, which
  is labelled "(debug)".
- **API keys**: create and delete keys for other apps and scripts (below).
- **Users** (admins): every account with its entry, file and phone counts;
  make admins, turn accounts off, sign them out everywhere, delete them.
  Admins can't read anyone's journal.
- **Server** (admins): version, storage used, and who can sign up (anyone,
  people with a code, or nobody) in `multi` mode.

The first account on a server is its admin.

Browsers only allow the encryption that API keys and password changes need
on HTTPS pages (or `localhost`), so do those over HTTPS. Everything else
works over plain HTTP on a home network.

### Back it up

Everything lives in the `/data` volume: `chirp.db` and `media/`. Stop the
server (or use `sqlite3 chirp.db ".backup ..."`) and copy that folder. The
copy is encrypted, so it's safe to keep anywhere; it still needs your
password to read.

### Update

```sh
git pull && docker compose up -d --build
```

## How encryption works

The app does all of this; the server only stores the results.

1. **Password → two keys.** PBKDF2-SHA256 (310,000 iterations by default,
   per-account random salt) turns the password into a master key. HKDF splits
   it into an **auth key**, the only thing sent at sign-in, and an **unlock
   key**, which never leaves the phone. The server stores SHA-256 of the auth
   key with the salt.
2. **Journal key.** On sign-up the app makes a random 256-bit journal key and
   uploads it wrapped (AES-256-GCM) with the unlock key. Changing the
   password re-wraps the same key; nothing is re-encrypted.
3. **Entries** are AES-256-GCM, bound to their entry id so the server can't
   swap them. Only the entry id, its last-changed time and whether the vault locks it
   are visible.
4. **Media** is AES-256-GCM in 1 MiB chunks, with chunk order and the end of
   the file authenticated. Files are named by an HMAC of their content hash,
   so the server can't tell whether you have a known file.

**There is no password reset.** If you forget your password the journal can't
be decrypted, by you or anyone else. Your phone keeps working, and its copy
can still sync to Google Drive or a new account.

What the server does see: your username, how many entries and files you have
and their sizes, when they change, which entries are locked, and device
names.

### API keys

An API key lets a script or another app use your journal without your
password. It looks like this:

```
cjk_<id>.<auth secret>.<unlock secret>
```

Send only `cjk_<id>.<auth secret>` as the bearer token. The third part
unlocks the key's own copy of the journal key, which the server stores
wrapped: `GET /v1/keys/self` returns it, and the client opens it with
AES-256-GCM under HKDF-SHA256(unlock secret, info `chirp-journal/api-key`),
AAD `api-key`. The server never sees the unlock part, so it still can't read
the journal; whoever holds the whole key can read what its scopes allow:

| Scope | Allows |
|---|---|
| `records:read` | list and read entries |
| `records:read-locked` | also see entries locked in the app's vault, and change or delete them (needs `records:read`) |
| `records:write` | add, change and delete entries |
| `media:read` | download photos, videos and voice notes |
| `media:write` | upload and delete them |
| `profile:read` | read the encrypted profile |

Without `records:read-locked` a key never gets locked entries. To make that
possible the app tells the server which entries are locked, so the server
knows that much (how many, and when they change), though still not what they
say. Photos and voice notes in locked entries are not hidden from
`media:read`.

Keys can't change the password, make other keys, or use admin pages.
Deleting a key on the web page stops it at once.

## API

[`openapi.yaml`](openapi.yaml) describes every endpoint. A client must follow
the encryption scheme above to share a journal with the app; the reference
implementation is `lib/services/sync/` in the app repository.

## Develop

```sh
dart pub get
dart test
CHIRP_DATA_DIR=./data dart run bin/server.dart
dart build cli -t bin/server.dart -o build   # what the Docker image runs
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately
([SECURITY.md](SECURITY.md)).

## License

[AGPL-3.0-or-later](LICENSE). If you run a modified copy for other people, you
must offer them its source.
