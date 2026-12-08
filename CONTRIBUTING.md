# Contributing to chirp-journal-server

Thanks for helping. For anything bigger than a small fix, open an issue
first so we can agree on the approach.

## Set up

You need the [Dart SDK](https://dart.dev/get-dart) (see `pubspec.yaml` for
the version). Docker is only needed to build the image.

```sh
dart pub get
dart test
CHIRP_DATA_DIR=./data CHIRP_MODE=multi dart run bin/server.dart
```

The web page is served from `web/` at http://localhost:8080. Browsers allow
the encryption it needs on `localhost`, so every feature works there.

To try it with the app, point a debug build of
[Chirp Journal](https://github.com/NOVACOAX/chirp-journal) at
`http://<your computer's address>:8080` (Settings → Sync → Your server). The
app's own server tests run against a server like this: see its
CONTRIBUTING.md.

## How it fits together

- `lib/src/api.dart`: routes, sign-in, API keys, admin endpoints.
- `lib/src/store.dart`: SQLite. Add a numbered migration for schema
  changes; never edit an old one.
- `web/`: the account and admin page. Plain JavaScript, no build step.
  `crypto.js` must derive the same keys as the app
  (`lib/services/sync/journal_crypto.dart` there).
- `openapi.yaml`: every endpoint. Update it with any API change.

## Rules that matter

- The server must never be able to read a journal. Anything it stores about
  entries beyond what the README's "How encryption works" lists needs
  discussion first.
- Keep the API compatible with app versions already on phones. Add fields
  and endpoints; don't change or remove them without a new API version.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org).
- Run `dart format` and `dart analyze` before opening a pull request, and
  add tests to `test/api_test.dart`.

## Licensing

By contributing you agree that your contribution is licensed under
[AGPL-3.0-or-later](LICENSE).

## Security and conduct

Report security problems privately (see [SECURITY.md](SECURITY.md)), not
in issues. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).
