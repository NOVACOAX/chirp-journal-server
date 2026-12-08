import 'dart:convert';
import 'dart:io';

import 'package:chirp_journal_server/server.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

void main() {
  late Directory dataDir;
  late Store store;
  late Handler handler;
  late DateTime now;

  Api makeApi(ServerConfig config) =>
      Api(store: store, config: config, clock: () => now);

  setUp(() async {
    dataDir = await Directory.systemTemp.createTemp('chirp_server_test');
    store = Store.inMemory();
    now = DateTime.utc(2026, 6, 1);
    handler = makeApi(ServerConfig(dataDir: dataDir.path)).handler;
  });

  tearDown(() async {
    store.close();
    await dataDir.delete(recursive: true);
  });

  Future<Response> send(
    String method,
    String path, {
    Object? json,
    List<int>? bytes,
    String? token,
    Map<String, String> headers = const {},
  }) async => handler(
    Request(
      method,
      Uri.parse('http://localhost$path'),
      body: json != null ? jsonEncode(json) : bytes,
      headers: {
        if (token != null) 'authorization': 'Bearer $token',
        if (bytes != null) 'content-length': '${bytes.length}',
        ...headers,
      },
    ),
  );

  Future<Map<String, dynamic>> body(Response r) async =>
      jsonDecode(await r.readAsString()) as Map<String, dynamic>;

  final salt = base64.encode(List.filled(16, 1));
  String key(int fill) => base64.encode(List.filled(32, fill));

  Map<String, Object> signup(String username, {int fill = 2}) => {
    'username': username,
    'authKey': key(fill),
    'salt': salt,
    'iterations': 310000,
    'wrappedKey': base64.encode([9, 9, 9]),
    'deviceName': 'Pixel',
  };

  Future<String> register(String username) async {
    final r = await send('POST', '/v1/auth/register', json: signup(username));
    expect(r.statusCode, 201);
    return (await body(r))['token'] as String;
  }

  group('accounts', () {
    test('register, then log in and get the wrapped key back', () async {
      await register('ana');

      final r = await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'ANA', 'authKey': key(2), 'deviceName': 'iPhone'},
      );

      expect(r.statusCode, 200);
      final json = await body(r);
      expect(json['wrappedKey'], base64.encode([9, 9, 9]));
      expect(json['username'], 'ana');
      expect(json['token'], isNotEmpty);
    });

    test('single-user mode closes sign-up after the first account', () async {
      await register('ana');

      final info = await body(await send('GET', '/v1/info'));
      final r = await send('POST', '/v1/auth/register', json: signup('bob'));

      expect(info['signupOpen'], isFalse);
      expect(r.statusCode, 403);
      expect((await body(r))['error'], 'signup_closed');
    });

    test('multi-user mode can require a sign-up code', () async {
      handler = makeApi(
        ServerConfig(
          dataDir: dataDir.path,
          mode: ServerMode.multi,
          signupCode: 'sesame',
        ),
      ).handler;

      final wrong = await send(
        'POST',
        '/v1/auth/register',
        json: signup('alex'),
      );
      final right = await send(
        'POST',
        '/v1/auth/register',
        json: {...signup('ana'), 'signupCode': 'sesame'},
      );
      final second = await send(
        'POST',
        '/v1/auth/register',
        json: {...signup('bob'), 'signupCode': 'sesame'},
      );

      expect(wrong.statusCode, 403);
      expect((await body(wrong))['error'], 'bad_signup_code');
      expect(right.statusCode, 201);
      expect(second.statusCode, 201);
    });

    test('a taken username is refused', () async {
      handler = makeApi(
        ServerConfig(dataDir: dataDir.path, mode: ServerMode.multi),
      ).handler;
      await register('ana');

      final r = await send('POST', '/v1/auth/register', json: signup('Ana'));

      expect(r.statusCode, 409);
    });

    test('weak key derivation is refused', () async {
      final r = await send(
        'POST',
        '/v1/auth/register',
        json: {...signup('ana'), 'iterations': 1000},
      );
      expect(r.statusCode, 400);
      expect((await body(r))['error'], 'weak_kdf');
    });

    test('params look the same for unknown names and stay stable', () async {
      await register('ana');

      final known = await body(
        await send('GET', '/v1/auth/params?username=ana'),
      );
      final unknown1 = await body(
        await send('GET', '/v1/auth/params?username=zed'),
      );
      final unknown2 = await body(
        await send('GET', '/v1/auth/params?username=zed'),
      );

      expect(known['salt'], salt);
      expect(unknown1.keys, known.keys);
      expect(unknown1, unknown2);
    });

    test('wrong passwords are rate limited', () async {
      await register('ana');
      Future<int> attempt(int fill) async => (await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'ana', 'authKey': key(fill)},
      )).statusCode;

      for (var i = 0; i < 10; i++) {
        expect(await attempt(3), 401);
      }
      expect(await attempt(2), 429);

      now = now.add(const Duration(minutes: 16));
      expect(await attempt(2), 200);
    });

    test('changing the password signs out other sessions', () async {
      final first = await register('ana');
      final login = await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'ana', 'authKey': key(2)},
      );
      final second = (await body(login))['token'] as String;

      final r = await send(
        'PUT',
        '/v1/auth/password',
        token: second,
        json: {
          'currentAuthKey': key(2),
          'authKey': key(5),
          'salt': salt,
          'iterations': 310000,
          'wrappedKey': base64.encode([7]),
        },
      );

      expect(r.statusCode, 204);
      expect((await send('GET', '/v1/devices', token: first)).statusCode, 401);
      expect((await send('GET', '/v1/devices', token: second)).statusCode, 200);
      final relogin = await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'ana', 'authKey': key(5)},
      );
      expect((await body(relogin))['wrappedKey'], base64.encode([7]));
    });

    test('logout ends the session', () async {
      final token = await register('ana');

      await send('POST', '/v1/auth/logout', token: token);

      expect((await send('GET', '/v1/records', token: token)).statusCode, 401);
    });

    test('deleting the account removes its data and media', () async {
      final token = await register('ana');
      final id = 'a' * 64;
      await send(
        'PUT',
        '/v1/media/$id',
        token: token,
        bytes: [1, 2, 3],
        headers: {'x-chirp-meta': 'm'},
      );

      final r = await send(
        'POST',
        '/v1/account/delete',
        token: token,
        json: {'authKey': key(2)},
      );

      expect(r.statusCode, 204);
      expect(Directory('${dataDir.path}/media/1').existsSync(), isFalse);
      expect((await send('GET', '/v1/info')).statusCode, 200);
      expect(store.userCount, 0);
    });
  });

  test('every data route needs a session', () async {
    for (final (method, path) in [
      ('GET', '/v1/records'),
      ('PUT', '/v1/records/e1'),
      ('GET', '/v1/media'),
      ('GET', '/v1/devices'),
    ]) {
      final r = await send(method, path, token: 'nope');
      expect(r.statusCode, 401, reason: '$method $path');
    }
  });

  group('records', () {
    late String token;
    setUp(() async => token = await register('ana'));

    Future<Map<String, dynamic>> list([String? since]) async => body(
      await send(
        'GET',
        '/v1/records${since == null ? '' : '?since=$since'}',
        token: token,
      ),
    );

    Future<bool> put(String id, int updatedAt, String data) async =>
        (await body(
              await send(
                'PUT',
                '/v1/records/$id',
                token: token,
                json: {'updatedAt': updatedAt, 'data': data},
              ),
            ))['stored']
            as bool;

    test('list returns changes after the cursor only', () async {
      await put('e1', 1, 'one');
      final first = await list();
      await put('e2', 1, 'two');

      final second = await list(first['cursor'] as String);

      expect([for (final r in first['records']) r['id']], ['e1']);
      expect([for (final r in second['records']) r['id']], ['e2']);
    });

    test('an older write never replaces a newer one', () async {
      expect(await put('e1', 10, 'new'), isTrue);
      expect(await put('e1', 5, 'old'), isFalse);

      final all = await list();
      expect(all['records'].single['data'], 'new');
    });

    test('a cursor from the future means start again', () async {
      final r = await send('GET', '/v1/records?since=999', token: token);
      expect(r.statusCode, 410);
    });

    test('users never see each other\'s records', () async {
      handler = makeApi(
        ServerConfig(dataDir: dataDir.path, mode: ServerMode.multi),
      ).handler;
      final other = await register('bob');
      await put('e1', 1, 'ana only');

      final r = await body(await send('GET', '/v1/records', token: other));

      expect(r['records'], isEmpty);
    });

    test('pages hold at most 500 records', () async {
      for (var i = 0; i < 501; i++) {
        await put('e$i', 1, 'x');
      }
      final first = await list();
      final second = await list(first['cursor'] as String);

      expect(first['records'], hasLength(500));
      expect(first['more'], isTrue);
      expect(second['records'], hasLength(1));
      expect(second['more'], isFalse);
    });

    test('delete removes a record', () async {
      await put('e1', 1, 'x');
      await send('DELETE', '/v1/records/e1', token: token);
      expect((await list())['records'], isEmpty);
    });

    test('ids are checked', () async {
      final r = await send(
        'PUT',
        '/v1/records/${'x' * 300}',
        token: token,
        json: {'updatedAt': 1, 'data': 'x'},
      );
      expect(r.statusCode, 400);
    });
  });

  group('media', () {
    late String token;
    final id = 'ab${'0' * 62}';
    setUp(() async => token = await register('ana'));

    test('upload, check, list, download and delete', () async {
      expect(
        (await send('HEAD', '/v1/media/$id', token: token)).statusCode,
        404,
      );

      final put = await send(
        'PUT',
        '/v1/media/$id',
        token: token,
        bytes: [1, 2, 3],
        headers: {'x-chirp-meta': 'sealed-hash'},
      );
      expect(put.statusCode, 201);
      expect(
        (await send('HEAD', '/v1/media/$id', token: token)).statusCode,
        200,
      );

      final listed = await body(await send('GET', '/v1/media', token: token));
      expect(listed['media'].single['meta'], 'sealed-hash');
      expect(listed['media'].single['size'], 3);

      final get = await send('GET', '/v1/media/$id', token: token);
      expect(await get.read().expand((c) => c).toList(), [1, 2, 3]);

      await send('DELETE', '/v1/media/$id', token: token);
      expect(
        (await send('GET', '/v1/media/$id', token: token)).statusCode,
        404,
      );
    });

    test('files over the size limit are refused and not kept', () async {
      handler = makeApi(
        ServerConfig(dataDir: dataDir.path, maxMediaBytes: 2),
      ).handler;

      final r = await send(
        'PUT',
        '/v1/media/$id',
        token: token,
        bytes: [1, 2, 3],
        headers: {'x-chirp-meta': 'm'},
      );

      expect(r.statusCode, 413);
      final listed = await body(await send('GET', '/v1/media', token: token));
      expect(listed['media'], isEmpty);
    });

    test('ids must be 64 hex characters', () async {
      final r = await send(
        'PUT',
        '/v1/media/../../etc',
        token: token,
        bytes: [1],
        headers: {'x-chirp-meta': 'm'},
      );
      expect(r.statusCode, anyOf(400, 404));
    });
  });

  test('devices are stored and listed', () async {
    final token = await register('ana');

    await send(
      'PUT',
      '/v1/devices/d1',
      token: token,
      json: {'name': 'Pixel', 'lastSyncAt': '2026-06-01T10:00:00Z'},
    );
    final r = await body(await send('GET', '/v1/devices', token: token));

    expect(r['devices'].single, {
      'id': 'd1',
      'name': 'Pixel',
      'lastSyncAt': '2026-06-01T10:00:00.000Z',
    });
  });

  test('a device can be forgotten', () async {
    final token = await register('ana');
    await send(
      'PUT',
      '/v1/devices/d1',
      token: token,
      json: {'name': 'Pixel', 'lastSyncAt': '2026-06-01T10:00:00Z'},
    );

    expect(
      (await send('DELETE', '/v1/devices/d1', token: token)).statusCode,
      204,
    );
    expect(
      (await send('DELETE', '/v1/devices/d1', token: token)).statusCode,
      404,
    );
    final r = await body(await send('GET', '/v1/devices', token: token));
    expect(r['devices'], isEmpty);
  });

  group('sessions per app install', () {
    const phone = '0123456789abcdef0123456789abcdef';
    const debugApp = 'fedcba9876543210fedcba9876543210';

    Future<String> login({String? deviceId, String name = 'Pixel'}) async {
      final r = await send(
        'POST',
        '/v1/auth/login',
        json: {
          'username': 'ana',
          'authKey': key(2),
          'deviceName': name,
          'deviceId': ?deviceId,
        },
      );
      expect(r.statusCode, 200);
      return (await body(r))['token'] as String;
    }

    Future<List<String>> sessionNames(String token) async => [
      for (final s in (await body(
        await send('GET', '/v1/sessions', token: token),
      ))['sessions'])
        s['deviceName'] as String,
    ];

    Future<int> status(String token) async =>
        (await send('GET', '/v1/devices', token: token)).statusCode;

    test('signing in again on an install replaces its session', () async {
      final first = await register('ana');
      final a = await login(deviceId: phone);
      final b = await login(deviceId: phone);
      final debug = await login(deviceId: debugApp, name: 'Pixel (debug)');

      expect(await status(a), 401);
      expect(await status(b), 200);
      expect(await status(debug), 200);
      // * The sign-up session named no install, so it stays.
      expect(await status(first), 200);
      expect(await sessionNames(b), hasLength(3));
    });

    test('without a deviceId every sign-in adds a session', () async {
      await register('ana');
      final a = await login();
      final b = await login();

      expect(await status(a), 200);
      expect(await sessionNames(b), hasLength(3));
    });

    test('an older session can be tied to its install', () async {
      final old = await register('ana');
      final other = await login(deviceId: phone);

      final r = await send(
        'PUT',
        '/v1/auth/session',
        token: old,
        json: {'deviceId': phone, 'deviceName': 'Pixel (debug)'},
      );

      expect(r.statusCode, 204);
      expect(await status(other), 401);
      expect(await sessionNames(old), ['Pixel (debug)']);
    });

    test('a bad deviceId is refused', () async {
      await register('ana');
      final r = await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'ana', 'authKey': key(2), 'deviceId': 'not hex'},
      );
      expect(r.statusCode, 400);
    });

    test('the server says it supports this', () async {
      final r = await body(await send('GET', '/v1/info'));
      expect(r['features'], contains('device-sessions'));
    });
  });

  group('admin, keys and profile', () {
    late String admin;
    setUp(() async {
      handler = makeApi(
        ServerConfig(dataDir: dataDir.path, mode: ServerMode.multi),
      ).handler;
      admin = await register('owner@example.com');
    });

    test('the first account is the admin; later ones are not', () async {
      final bob = await register('bob@example.com');
      final a = await body(await send('GET', '/v1/account', token: admin));
      final b = await body(await send('GET', '/v1/account', token: bob));

      expect(a['isAdmin'], isTrue);
      expect(b['isAdmin'], isFalse);
      expect(
        (await send('GET', '/v1/admin/users', token: bob)).statusCode,
        403,
      );
    });

    test('admins list, disable and delete users', () async {
      final bob = await register('bob@example.com');
      final users = await body(
        await send('GET', '/v1/admin/users', token: admin),
      );
      final bobId = (users['users'] as List).firstWhere(
        (u) => u['username'] == 'bob@example.com',
      )['id'];

      await send(
        'PATCH',
        '/v1/admin/users/$bobId',
        token: admin,
        json: {'disabled': true},
      );
      expect((await send('GET', '/v1/records', token: bob)).statusCode, 401);
      final login = await send(
        'POST',
        '/v1/auth/login',
        json: {'username': 'bob@example.com', 'authKey': key(2)},
      );
      expect(login.statusCode, 403);

      final del = await send('DELETE', '/v1/admin/users/$bobId', token: admin);
      expect(del.statusCode, 204);
      expect(store.userCount, 1);
    });

    test('the last admin cannot be removed', () async {
      final users = await body(
        await send('GET', '/v1/admin/users', token: admin),
      );
      final id = (users['users'] as List).single['id'];
      final r = await send(
        'PATCH',
        '/v1/admin/users/$id',
        token: admin,
        json: {'isAdmin': false},
      );
      expect(r.statusCode, 409);
    });

    test('admins set who may sign up', () async {
      await send(
        'PUT',
        '/v1/admin/settings',
        token: admin,
        json: {'signup': 'code', 'signupCode': 'letmein'},
      );
      final info = await body(await send('GET', '/v1/info'));
      expect(info['signupNeedsCode'], isTrue);
      final without = await send(
        'POST',
        '/v1/auth/register',
        json: signup('carol@example.com'),
      );
      final withCode = await send(
        'POST',
        '/v1/auth/register',
        json: {...signup('carol@example.com'), 'signupCode': 'letmein'},
      );
      expect(without.statusCode, 403);
      expect(withCode.statusCode, 201);

      await send(
        'PUT',
        '/v1/admin/settings',
        token: admin,
        json: {'signup': 'closed'},
      );
      expect((await body(await send('GET', '/v1/info')))['signupOpen'], false);
    });

    test('API keys are limited to their scopes', () async {
      final secret = base64Url.encode(List.filled(32, 4)).replaceAll('=', '');
      final created = await send(
        'POST',
        '/v1/keys',
        token: admin,
        json: {
          'name': 'Reader',
          'scopes': ['records:read'],
          'authSecret': secret,
          'wrappedKey': base64.encode([1, 2]),
        },
      );
      expect(created.statusCode, 201);
      final id = (await body(created))['id'];
      final apiKey = 'cjk_$id.$secret';

      expect((await send('GET', '/v1/records', token: apiKey)).statusCode, 200);
      final write = await send(
        'PUT',
        '/v1/records/e1',
        token: apiKey,
        json: {'updatedAt': 1, 'data': 'x'},
      );
      expect(write.statusCode, 403);
      expect((await send('GET', '/v1/keys', token: apiKey)).statusCode, 403);
      final self = await body(
        await send('GET', '/v1/keys/self', token: apiKey),
      );
      expect(self['wrappedKey'], base64.encode([1, 2]));
      expect(
        (await send('GET', '/v1/records', token: 'cjk_$id.wrong')).statusCode,
        401,
      );

      await send('DELETE', '/v1/keys/$id', token: admin);
      expect((await send('GET', '/v1/records', token: apiKey)).statusCode, 401);
    });

    test('only keys that may read locked entries get them', () async {
      Future<String> makeKey(String name, List<String> scopes) async {
        final secret = base64Url
            .encode(List.filled(32, name.length))
            .replaceAll('=', '');
        final created = await send(
          'POST',
          '/v1/keys',
          token: admin,
          json: {
            'name': name,
            'scopes': scopes,
            'authSecret': secret,
            'wrappedKey': base64.encode([1, 2]),
          },
        );
        expect(created.statusCode, 201);
        return 'cjk_${(await body(created))['id']}.$secret';
      }

      Future<Response> put(String id, Map<String, Object> json, String t) =>
          send('PUT', '/v1/records/$id', token: t, json: json);
      Future<Set<String>> ids(String t) async => {
        for (final r
            in (await body(
                  await send('GET', '/v1/records', token: t),
                ))['records']
                as List)
          r['id'] as String,
      };

      expect(
        (await put('open', {'updatedAt': 1, 'data': 'a'}, admin)).statusCode,
        200,
      );
      expect(
        (await put('secret', {
          'updatedAt': 1,
          'data': 'b',
          'locked': true,
        }, admin)).statusCode,
        200,
      );
      // * Leaving the flag out (older apps) keeps it.
      expect(
        (await put('secret', {'updatedAt': 2, 'data': 'c'}, admin)).statusCode,
        200,
      );

      final plain = await makeKey('Plain', ['records:read', 'records:write']);
      final full = await makeKey('Everything', [
        'records:read',
        'records:read-locked',
        'records:write',
      ]);

      expect(await ids(plain), {'open'});
      expect(await ids(full), {'open', 'secret'});
      expect(await ids(admin), {'open', 'secret'});

      // * A key that can't see it can't unlock it by writing over it.
      final overwrite = await put('secret', {
        'updatedAt': 3,
        'data': 'd',
        'locked': false,
      }, plain);
      expect(overwrite.statusCode, 403);
      expect(
        (await send('DELETE', '/v1/records/secret', token: plain)).statusCode,
        403,
      );
      expect(await ids(plain), {'open'});

      // * Locking needs nothing special; unlocking shows it again.
      expect(
        (await put('open', {
          'updatedAt': 2,
          'data': 'e',
          'locked': true,
        }, plain)).statusCode,
        200,
      );
      expect(await ids(plain), isEmpty);
      await put('open', {'updatedAt': 3, 'data': 'f', 'locked': false}, admin);
      expect(await ids(plain), {'open'});

      final alone = await send(
        'POST',
        '/v1/keys',
        token: admin,
        json: {
          'name': 'Bad',
          'scopes': ['records:read-locked'],
          'authSecret': base64Url
              .encode(List.filled(32, 7))
              .replaceAll('=', ''),
          'wrappedKey': base64.encode([1, 2]),
        },
      );
      expect(alone.statusCode, 400);
      expect(
        (await body(await send('GET', '/v1/info')))['features'],
        contains('locked-records'),
      );
    });

    test('sessions can be listed and signed out', () async {
      final login = await body(
        await send(
          'POST',
          '/v1/auth/login',
          json: {
            'username': 'owner@example.com',
            'authKey': key(2),
            'deviceName': 'Laptop',
          },
        ),
      );
      final list = await body(await send('GET', '/v1/sessions', token: admin));
      final laptop = (list['sessions'] as List).firstWhere(
        (s) => s['deviceName'] == 'Laptop',
      );

      await send('DELETE', '/v1/sessions/${laptop['id']}', token: admin);

      expect(
        (await send('GET', '/v1/records', token: login['token'])).statusCode,
        401,
      );
      expect((await send('GET', '/v1/records', token: admin)).statusCode, 200);
    });

    test('the profile is stored as given', () async {
      expect(
        (await body(await send('GET', '/v1/profile', token: admin)))['data'],
        isNull,
      );
      await send('PUT', '/v1/profile', token: admin, json: {'data': 'sealed'});
      expect(
        (await body(await send('GET', '/v1/profile', token: admin)))['data'],
        'sealed',
      );
    });
  });

  test('the web page is served with a strict content policy', () async {
    final web = Directory('${dataDir.path}/web')..createSync();
    File('${web.path}/index.html').writeAsStringSync('<h1>hi</h1>');
    handler = makeApi(
      ServerConfig(dataDir: dataDir.path, webDir: web.path),
    ).handler;

    final page = await send('GET', '/');
    final other = await send('GET', '/secret.txt');

    expect(page.statusCode, 200);
    expect(await page.readAsString(), '<h1>hi</h1>');
    expect(page.headers['content-security-policy'], contains("'self'"));
    expect(other.statusCode, 404);
  });
}
