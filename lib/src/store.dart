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
    this.isAdmin = false,
    this.disabled = false,
    this.profile,
  });

  final int id;
  final String username;
  final String salt;
  final int iterations;
  final String authHash;
  final String wrappedKey;
  final bool isAdmin;
  final bool disabled;

  /// The app's encrypted profile (name, photo). Opaque to the server.
  final String? profile;
}

/// A key a user made so another app can reach their journal. The server
/// keeps a hash of its auth part and the journal key wrapped by its other
/// part, which never reaches the server.
class ApiKey {
  ApiKey({
    required this.id,
    required this.userId,
    required this.name,
    required this.scopes,
    required this.wrappedKey,
    required this.createdAt,
    this.lastUsedAt,
  });

  final String id;
  final int userId;
  final String name;
  final Set<String> scopes;
  final String wrappedKey;
  final int createdAt;
  final int? lastUsedAt;

  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'scopes': scopes.toList()..sort(),
    'createdAt': _iso(createdAt),
    'lastUsedAt': lastUsedAt == null ? null : _iso(lastUsedAt!),
  };
}

String _iso(int ms) =>
    DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true).toIso8601String();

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

  /// Brings the schema up to date in one transaction, so a failed
  /// step leaves the database as it was instead of half migrated.
  void _migrate() {
    db.execute('BEGIN IMMEDIATE');
    try {
      _migrateSteps();
      db.execute('COMMIT');
    } catch (_) {
      db.execute('ROLLBACK');
      rethrow;
    }
  }

  void _migrateSteps() {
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
    if (version < 2) {
      db.execute('''
        ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE users ADD COLUMN profile TEXT;
        UPDATE users SET is_admin = 1 WHERE id = (SELECT MIN(id) FROM users);
        CREATE TABLE api_keys (
          id TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          scopes TEXT NOT NULL,
          auth_hash TEXT NOT NULL,
          wrapped_key TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER
        ) STRICT;
        PRAGMA user_version = 2;
      ''');
    }
    if (version < 3) {
      // * Whether the app's vault locks the entry. Only this is in the clear;
      // * API keys without records:read-locked never get locked records.
      db.execute('''
        ALTER TABLE records ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
        PRAGMA user_version = 3;
      ''');
    }
    if (version < 4) {
      // * The app install a session belongs to, so signing in again on the
      // * same install replaces its old session instead of adding one.
      db.execute('''
        ALTER TABLE sessions ADD COLUMN device_id TEXT;
        CREATE INDEX sessions_by_device ON sessions (user_id, device_id);
        PRAGMA user_version = 4;
      ''');
    }
  }

  // ── Settings ─────────────────────────────────────────────────────────────

  String? setting(String key) {
    final rows = db.select('SELECT value FROM meta WHERE key = ?', [
      'setting:$key',
    ]);
    return rows.isEmpty ? null : rows.first['value'] as String;
  }

  void setSetting(String key, String? value) => value == null
      ? db.execute('DELETE FROM meta WHERE key = ?', ['setting:$key'])
      : db.execute(
          'INSERT INTO meta (key, value) VALUES (?, ?) '
          'ON CONFLICT (key) DO UPDATE SET value = excluded.value',
          ['setting:$key', value],
        );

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
    isAdmin: row['is_admin'] == 1,
    disabled: row['disabled'] == 1,
    profile: row['profile'] as String?,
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
      // * The first account runs the server.
      db.execute(
        'INSERT INTO users (username, salt, iterations, auth_hash, '
        'wrapped_key, created_at, is_admin) VALUES (?, ?, ?, ?, ?, ?, '
        '(SELECT COUNT(*) = 0 FROM users))',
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

  /// A new session token for [userId]. Only its hash is stored. With a
  /// [deviceId] (an app install), that install's earlier sessions end.
  String createSession(int userId, String deviceName, {String? deviceId}) {
    final token = randomToken();
    if (deviceId != null) _endDeviceSessions(userId, deviceId);
    db.execute(
      'INSERT INTO sessions (token_hash, user_id, device_name, device_id, '
      'created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?)',
      [sha256Hex(utf8.encode(token)), userId, deviceName, deviceId, _now, _now],
    );
    return token;
  }

  /// Marks the session [token] as app install [deviceId], called
  /// [deviceName], and ends that install's other sessions.
  void setSessionDevice(
    int userId,
    String token,
    String deviceId,
    String deviceName,
  ) {
    final hash = sha256Hex(utf8.encode(token));
    db.execute(
      'DELETE FROM sessions WHERE user_id = ? AND device_id = ? '
      'AND token_hash != ?',
      [userId, deviceId, hash],
    );
    db.execute(
      'UPDATE sessions SET device_id = ?, device_name = ? WHERE token_hash = ?',
      [deviceId, deviceName, hash],
    );
  }

  void _endDeviceSessions(int userId, String deviceId) => db.execute(
    'DELETE FROM sessions WHERE user_id = ? AND device_id = ?',
    [userId, deviceId],
  );

  /// The user [token] belongs to, or null. Disabled accounts have none.
  int? sessionUser(String token) {
    final hash = sha256Hex(utf8.encode(token));
    final rows = db.select(
      'SELECT s.user_id, s.last_used_at FROM sessions s '
      'JOIN users u ON u.id = s.user_id '
      'WHERE s.token_hash = ? AND u.disabled = 0',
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

  /// Records changed after [since], oldest change first. Without
  /// [withLocked], records the app's vault locks are left out.
  List<StoredRecord> recordsSince(
    int userId,
    int since,
    int limit, {
    bool withLocked = true,
  }) => [
    for (final row in db.select(
      'SELECT id, updated_at, data, seq FROM records '
      'WHERE user_id = ? AND seq > ? ${withLocked ? '' : 'AND locked = 0 '}'
      'ORDER BY seq LIMIT ?',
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
  /// it was stored. A null [locked] keeps the record's flag (older apps
  /// don't send it).
  bool putRecord(
    int userId,
    String id,
    int updatedAt,
    String data, {
    bool? locked,
  }) {
    final flag = locked == null ? null : (locked ? 1 : 0);
    db.execute(
      'INSERT INTO records (user_id, id, updated_at, data, seq, locked) '
      'VALUES (?, ?, ?, ?, ?, COALESCE(?, 0)) '
      'ON CONFLICT (user_id, id) DO UPDATE SET '
      'updated_at = excluded.updated_at, data = excluded.data, '
      'seq = excluded.seq, locked = COALESCE(?, records.locked) '
      'WHERE excluded.updated_at >= records.updated_at',
      [userId, id, updatedAt, data, _nextSeq(), flag, flag],
    );
    return db.updatedRows > 0;
  }

  /// Whether record [id] is there and locked by the app's vault.
  bool recordLocked(int userId, String id) => db.select(
    'SELECT 1 FROM records WHERE user_id = ? AND id = ? AND locked = 1',
    [userId, id],
  ).isNotEmpty;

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

  /// Forgets device [id]. Returns whether there was one.
  bool deleteDevice(int userId, String id) {
    db.execute('DELETE FROM devices WHERE user_id = ? AND id = ?', [
      userId,
      id,
    ]);
    return db.updatedRows > 0;
  }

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

  // ── Sessions, profile, admin ─────────────────────────────────────────────

  /// A session's public id: the start of its token hash.
  static String sessionId(String token) =>
      sha256Hex(utf8.encode(token)).substring(0, 16);

  List<Map<String, Object>> sessions(int userId) => [
    for (final row in db.select(
      'SELECT token_hash, device_name, created_at, last_used_at FROM sessions '
      'WHERE user_id = ? ORDER BY last_used_at DESC',
      [userId],
    ))
      {
        'id': (row['token_hash'] as String).substring(0, 16),
        'deviceName': row['device_name'] as String,
        'createdAt': _iso(row['created_at'] as int),
        'lastUsedAt': _iso(row['last_used_at'] as int),
      },
  ];

  /// Ends the session whose public id is [id]. Returns whether one ended.
  bool deleteSessionById(int userId, String id) {
    if (!RegExp(r'^[0-9a-f]{16}$').hasMatch(id)) return false;
    db.execute('DELETE FROM sessions WHERE user_id = ? AND token_hash LIKE ?', [
      userId,
      '$id%',
    ]);
    return db.updatedRows > 0;
  }

  void deleteAllSessions(int userId) =>
      db.execute('DELETE FROM sessions WHERE user_id = ?', [userId]);

  void setProfile(int userId, String? profile) => db.execute(
    'UPDATE users SET profile = ? WHERE id = ?',
    [profile, userId],
  );

  void setAdmin(int userId, bool admin) => db.execute(
    'UPDATE users SET is_admin = ? WHERE id = ?',
    [admin ? 1 : 0, userId],
  );

  void setDisabled(int userId, bool disabled) {
    db.execute('UPDATE users SET disabled = ? WHERE id = ?', [
      disabled ? 1 : 0,
      userId,
    ]);
    if (disabled) deleteAllSessions(userId);
  }

  int get adminCount =>
      db
              .select(
                'SELECT COUNT(*) AS n FROM users WHERE is_admin = 1 '
                'AND disabled = 0',
              )
              .first['n']
          as int;

  /// Every account with what it stores, for the admin page.
  List<Map<String, Object?>> userSummaries() => [
    for (final row in db.select('''
      SELECT u.id, u.username, u.is_admin, u.disabled, u.created_at,
        (SELECT COUNT(*) FROM records r WHERE r.user_id = u.id) AS records,
        (SELECT COUNT(*) FROM media m WHERE m.user_id = u.id) AS media,
        (SELECT COALESCE(SUM(size), 0) FROM media m WHERE m.user_id = u.id)
          AS media_bytes,
        (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS devices,
        (SELECT COUNT(*) FROM api_keys k WHERE k.user_id = u.id) AS api_keys,
        (SELECT MAX(last_used_at) FROM sessions s WHERE s.user_id = u.id)
          AS last_active
      FROM users u ORDER BY u.id
    '''))
      {
        'id': row['id'],
        'username': row['username'],
        'isAdmin': row['is_admin'] == 1,
        'disabled': row['disabled'] == 1,
        'createdAt': _iso(row['created_at'] as int),
        'records': row['records'],
        'media': row['media'],
        'mediaBytes': row['media_bytes'],
        'devices': row['devices'],
        'apiKeys': row['api_keys'],
        'lastActiveAt': row['last_active'] == null
            ? null
            : _iso(row['last_active'] as int),
      },
  ];

  // ── API keys ─────────────────────────────────────────────────────────────

  void createApiKey({
    required String id,
    required int userId,
    required String name,
    required Set<String> scopes,
    required String authHash,
    required String wrappedKey,
  }) => db.execute(
    'INSERT INTO api_keys (id, user_id, name, scopes, auth_hash, wrapped_key, '
    'created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [
      id,
      userId,
      name,
      (scopes.toList()..sort()).join(' '),
      authHash,
      wrappedKey,
      _now,
    ],
  );

  ApiKey _apiKey(Row row) => ApiKey(
    id: row['id'] as String,
    userId: row['user_id'] as int,
    name: row['name'] as String,
    scopes: (row['scopes'] as String).split(' ').toSet(),
    wrappedKey: row['wrapped_key'] as String,
    createdAt: row['created_at'] as int,
    lastUsedAt: row['last_used_at'] as int?,
  );

  List<ApiKey> apiKeys(int userId) => [
    for (final row in db.select(
      'SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at',
      [userId],
    ))
      _apiKey(row),
  ];

  /// The key with [id] whose auth part hashes to [authHash], for an
  /// enabled account.
  ApiKey? verifyApiKey(String id, String authHash) {
    final rows = db.select(
      'SELECT k.* FROM api_keys k JOIN users u ON u.id = k.user_id '
      'WHERE k.id = ? AND u.disabled = 0',
      [id],
    );
    if (rows.isEmpty) return null;
    final stored = rows.first['auth_hash'] as String;
    if (!constantTimeEquals(stored, authHash)) return null;
    final key = _apiKey(rows.first);
    if (_now - (key.lastUsedAt ?? 0) > 3600 * 1000) {
      db.execute('UPDATE api_keys SET last_used_at = ? WHERE id = ?', [
        _now,
        id,
      ]);
    }
    return key;
  }

  bool deleteApiKey(int userId, String id) {
    db.execute('DELETE FROM api_keys WHERE user_id = ? AND id = ?', [
      userId,
      id,
    ]);
    return db.updatedRows > 0;
  }

  /// Bytes the database and media take on disk, for the admin page.
  int get databaseBytes {
    final page = db.select('PRAGMA page_size').first.values.first as int;
    final count = db.select('PRAGMA page_count').first.values.first as int;
    return page * count;
  }

  void close() => db.close();
}

bool constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}
