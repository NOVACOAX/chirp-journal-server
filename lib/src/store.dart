import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:sqlite3/sqlite3.dart';

/// An account. The server never sees the password: only an auth key the
/// app derives from it, and the journal key wrapped by another key derived
/// from it.
class User {
  User({
    required this.id,
    required this.username,
    required this.salt,
    required this.iterations,
    required this.authHash,
    required this.wrappedKey,
  });

  final int id;
  final String username;
  final String salt;
  final int iterations;
  final String authHash;
  final String wrappedKey;
}

class StoredRecord {
  StoredRecord(this.id, this.updatedAt, this.data, this.seq);

  final String id;
  final int updatedAt;
  final String data;
  final int seq;

  Map<String, Object> toJson() => {
    'id': id,
    'updatedAt': updatedAt,
    'data': data,
  };
}

class StoredMedia {
  StoredMedia(this.id, this.meta, this.size, this.createdAt);

  final String id;
  final String meta;
  final int size;
  final int createdAt;

  Map<String, Object> toJson() => {
    'id': id,
    'meta': meta,
    'size': size,
    'createdAt': DateTime.fromMillisecondsSinceEpoch(
      createdAt,
      isUtc: true,
    ).toIso8601String(),
  };
}

String sha256Hex(List<int> bytes) => sha256.convert(bytes).toString();

String randomToken([int bytes = 32]) {
  final random = Random.secure();
  return base64Url
      .encode(List<int>.generate(bytes, (_) => random.nextInt(256)))
      .replaceAll('=', '');
}

/// Everything the server keeps, in one SQLite database.
class Store {
  Store(this.db) {
    db.execute('PRAGMA foreign_keys = ON');
    db.execute('PRAGMA journal_mode = WAL');
    db.execute('PRAGMA busy_timeout = 5000');
    _migrate();
  }

  factory Store.open(String path) => Store(sqlite3.open(path));
  factory Store.inMemory() => Store(sqlite3.openInMemory());

  final Database db;

  int get _now => DateTime.now().millisecondsSinceEpoch;

  void _migrate() {
    final version = db.select('PRAGMA user_version').first.values.first as int;
    if (version < 1) {
      db.execute('''
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
        CREATE TABLE users (
          id INTEGER PRIMARY KEY,
          username TEXT NOT NULL UNIQUE COLLATE NOCASE,
          salt TEXT NOT NULL,
          iterations INTEGER NOT NULL,
          auth_hash TEXT NOT NULL,
          wrapped_key TEXT NOT NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE sessions (
          token_hash TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          device_name TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE seq (id INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE TABLE records (
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          id TEXT NOT NULL,
          updated_at INTEGER NOT NULL,
          data TEXT NOT NULL,
          seq INTEGER NOT NULL,
          PRIMARY KEY (user_id, id)
        ) STRICT;
        CREATE INDEX records_by_seq ON records (user_id, seq);
        CREATE TABLE media (
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          id TEXT NOT NULL,
          meta TEXT NOT NULL,
          size INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          PRIMARY KEY (user_id, id)
        ) STRICT;
        CREATE TABLE devices (
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          id TEXT NOT NULL,
          name TEXT NOT NULL,
          last_sync_at INTEGER NOT NULL,
          PRIMARY KEY (user_id, id)
        ) STRICT;
        PRAGMA user_version = 1;
      ''');
    }
  }

  /// A random secret made on first start, for answers about accounts that
  /// don't exist (so they look like ones that do).
  String get secret {
    final row = db.select("SELECT value FROM meta WHERE key = 'secret'");
    if (row.isNotEmpty) return row.first['value'] as String;
    final value = randomToken();
    db.execute("INSERT INTO meta (key, value) VALUES ('secret', ?)", [value]);
    return value;
  }

  // ── Users and sessions ───────────────────────────────────────────────────

  int get userCount =>
      db.select('SELECT COUNT(*) AS n FROM users').first['n'] as int;

  User? userByName(String username) {
    final rows = db.select('SELECT * FROM users WHERE username = ?', [
      username,
    ]);
    return rows.isEmpty ? null : _user(rows.first);
  }

  User? userById(int id) {
    final rows = db.select('SELECT * FROM users WHERE id = ?', [id]);
    return rows.isEmpty ? null : _user(rows.first);
  }

  User _user(Row row) => User(
    id: row['id'] as int,
    username: row['username'] as String,
    salt: row['salt'] as String,
    iterations: row['iterations'] as int,
    authHash: row['auth_hash'] as String,
    wrappedKey: row['wrapped_key'] as String,
  );

  /// Creates a user, or returns null when the name is taken.
  int? createUser({
    required String username,
    required String salt,
    required int iterations,
    required String authHash,
    required String wrappedKey,
  }) {
    try {
      db.execute(
        'INSERT INTO users (username, salt, iterations, auth_hash, '
        'wrapped_key, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        [username, salt, iterations, authHash, wrappedKey, _now],
      );
      return db.lastInsertRowId;
    } on SqliteException catch (e) {
      if (e.extendedResultCode == 2067) return null; // * UNIQUE failed.
      rethrow;
    }
  }

  void updateCredentials(
    int userId, {
    required String salt,
    required int iterations,
    required String authHash,
    required String wrappedKey,
  }) {
    db.execute(
      'UPDATE users SET salt = ?, iterations = ?, auth_hash = ?, '
      'wrapped_key = ? WHERE id = ?',
      [salt, iterations, authHash, wrappedKey, userId],
    );
  }

  void deleteUser(int userId) =>
      db.execute('DELETE FROM users WHERE id = ?', [userId]);

  /// A new session token for [userId]. Only its hash is stored.
  String createSession(int userId, String deviceName) {
    final token = randomToken();
    db.execute(
      'INSERT INTO sessions (token_hash, user_id, device_name, created_at, '
      'last_used_at) VALUES (?, ?, ?, ?, ?)',
      [sha256Hex(utf8.encode(token)), userId, deviceName, _now, _now],
    );
    return token;
  }

  /// The user [token] belongs to, or null.
  int? sessionUser(String token) {
    final hash = sha256Hex(utf8.encode(token));
    final rows = db.select(
      'SELECT user_id, last_used_at FROM sessions WHERE token_hash = ?',
      [hash],
    );
    if (rows.isEmpty) return null;
    // * Write the time at most once an hour, not on every request.
    if (_now - (rows.first['last_used_at'] as int) > 3600 * 1000) {
      db.execute('UPDATE sessions SET last_used_at = ? WHERE token_hash = ?', [
        _now,
        hash,
      ]);
    }
    return rows.first['user_id'] as int;
  }

  void deleteSession(String token) => db.execute(
    'DELETE FROM sessions WHERE token_hash = ?',
    [sha256Hex(utf8.encode(token))],
  );

  void deleteOtherSessions(int userId, String keepToken) => db.execute(
    'DELETE FROM sessions WHERE user_id = ? AND token_hash != ?',
    [userId, sha256Hex(utf8.encode(keepToken))],
  );

  // ── Records ──────────────────────────────────────────────────────────────

  /// The highest change number ever handed out.
  int get maxSeq {
    final rows = db.select(
      "SELECT seq FROM sqlite_sequence WHERE name = 'seq'",
    );
    return rows.isEmpty ? 0 : rows.first['seq'] as int;
  }

  int _nextSeq() {
    db.execute('INSERT INTO seq DEFAULT VALUES');
    final seq = db.lastInsertRowId;
    db.execute('DELETE FROM seq WHERE id < ?', [seq]);
    return seq;
  }

  /// Records changed after [since], oldest change first.
  List<StoredRecord> recordsSince(int userId, int since, int limit) => [
    for (final row in db.select(
      'SELECT id, updated_at, data, seq FROM records '
      'WHERE user_id = ? AND seq > ? ORDER BY seq LIMIT ?',
      [userId, since, limit],
    ))
      StoredRecord(
        row['id'] as String,
        row['updated_at'] as int,
        row['data'] as String,
        row['seq'] as int,
      ),
  ];

  /// Stores a record unless a newer one is already there. Returns whether
  /// it was stored.
  bool putRecord(int userId, String id, int updatedAt, String data) {
    db.execute(
      'INSERT INTO records (user_id, id, updated_at, data, seq) '
      'VALUES (?, ?, ?, ?, ?) '
      'ON CONFLICT (user_id, id) DO UPDATE SET '
      'updated_at = excluded.updated_at, data = excluded.data, '
      'seq = excluded.seq WHERE excluded.updated_at >= records.updated_at',
      [userId, id, updatedAt, data, _nextSeq()],
    );
    return db.updatedRows > 0;
  }

  void deleteRecord(int userId, String id) => db.execute(
    'DELETE FROM records WHERE user_id = ? AND id = ?',
    [userId, id],
  );

  // ── Media ────────────────────────────────────────────────────────────────

  StoredMedia? media(int userId, String id) {
    final rows = db.select('SELECT * FROM media WHERE user_id = ? AND id = ?', [
      userId,
      id,
    ]);
    return rows.isEmpty ? null : _media(rows.first);
  }

  List<StoredMedia> allMedia(int userId) => [
    for (final row in db.select(
      'SELECT * FROM media WHERE user_id = ? ORDER BY created_at',
      [userId],
    ))
      _media(row),
  ];

  StoredMedia _media(Row row) => StoredMedia(
    row['id'] as String,
    row['meta'] as String,
    row['size'] as int,
    row['created_at'] as int,
  );

  void putMedia(int userId, String id, String meta, int size) => db.execute(
    'INSERT INTO media (user_id, id, meta, size, created_at) '
    'VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING',
    [userId, id, meta, size, _now],
  );

  void deleteMedia(int userId, String id) => db.execute(
    'DELETE FROM media WHERE user_id = ? AND id = ?',
    [userId, id],
  );

  // ── Devices ──────────────────────────────────────────────────────────────

  void putDevice(int userId, String id, String name, int lastSyncAt) =>
      db.execute(
        'INSERT INTO devices (user_id, id, name, last_sync_at) '
        'VALUES (?, ?, ?, ?) ON CONFLICT (user_id, id) DO UPDATE SET '
        'name = excluded.name, last_sync_at = excluded.last_sync_at',
        [userId, id, name, lastSyncAt],
      );

  List<Map<String, Object>> devices(int userId) => [
    for (final row in db.select(
      'SELECT id, name, last_sync_at FROM devices WHERE user_id = ?',
      [userId],
    ))
      {
        'id': row['id'] as String,
        'name': row['name'] as String,
        'lastSyncAt': DateTime.fromMillisecondsSinceEpoch(
          row['last_sync_at'] as int,
          isUtc: true,
        ).toIso8601String(),
      },
  ];

  void close() => db.close();
}
