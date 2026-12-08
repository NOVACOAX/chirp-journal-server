import 'package:chirp_journal_server/server.dart';
import 'package:sqlite3/sqlite3.dart';
import 'package:test/test.dart';

int schemaVersion(Database db) =>
    db.select('PRAGMA user_version').first.values.first as int;

/// A database as schema v3 left it: v4's column and index taken back out.
Database v3Database() {
  final store = Store.inMemory();
  store.createUser(
    username: 'ada',
    salt: 's',
    iterations: 1,
    authHash: 'h',
    wrappedKey: 'k',
  );
  store.createSession(1, 'Phone');
  store.db.execute('''
    DROP INDEX sessions_by_device;
    ALTER TABLE sessions DROP COLUMN device_id;
    PRAGMA user_version = 3;
  ''');
  return store.db;
}

void main() {
  test('a v3 database migrates to v4 and keeps its rows', () {
    final db = v3Database();
    final store = Store(db);

    expect(schemaVersion(db), 4);
    expect(db.select('SELECT username FROM users').single['username'], 'ada');
    expect(
      db.select('SELECT device_id FROM sessions').single['device_id'],
      isNull,
    );
    expect(store.createSession(1, 'Phone', deviceId: 'install-1'), isNotEmpty);
  });

  test('a failed migration leaves the database as it was', () {
    final db = v3Database();
    // * Makes v4's CREATE INDEX fail after its ALTER TABLE has run.
    db.execute('CREATE TABLE sessions_by_device (x)');

    expect(() => Store(db), throwsA(isA<SqliteException>()));
    expect(schemaVersion(db), 3);
    final columns = db
        .select('PRAGMA table_info(sessions)')
        .map((row) => row['name']);
    expect(columns, isNot(contains('device_id')));
  });
}
