import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

import 'config.dart';
import 'rate_limit.dart';
import 'store.dart';

const serverVersion = '0.1.0';

/// Lowest PBKDF2 iteration count the server accepts from the app.
const minIterations = 100000;

final _usernamePattern = RegExp(r'^[A-Za-z0-9._@+-]{3,64}$');
final _idPattern = RegExp(r'^[A-Za-z0-9._:-]{1,200}$');
final _mediaIdPattern = RegExp(r'^[0-9a-f]{64}$');

/// An error answered as `{"error": code, "message": ...}`.
class ApiError implements Exception {
  ApiError(this.status, this.code, this.message);

  final int status;
  final String code;
  final String message;

  Response toResponse() => _json(status, {'error': code, 'message': message});
}

Response _json(int status, Object body) => Response(
  status,
  body: jsonEncode(body),
  headers: {HttpHeaders.contentTypeHeader: 'application/json'},
);

Response _ok(Object body) => _json(200, body);

/// The HTTP API. See `openapi.yaml`.
class Api {
  Api({required this.store, required this.config, DateTime Function()? clock})
    : _clock = clock ?? DateTime.now,
      _limiter = RateLimiter(clock: clock ?? DateTime.now);

  final Store store;
  final ServerConfig config;
  final DateTime Function() _clock;
  final RateLimiter _limiter;

  static const maxJsonBytes = 16 * 1024 * 1024;
  static const pageSize = 500;

  Handler get handler {
    final router = Router()
      ..get('/healthz', (Request _) => Response.ok('ok'))
      ..get('/v1/info', _info)
      ..get('/v1/auth/params', _params)
      ..post('/v1/auth/register', _register)
      ..post('/v1/auth/login', _login)
      ..post('/v1/auth/logout', _authed(_logout))
      ..put('/v1/auth/password', _authed(_changePassword))
      ..post('/v1/account/delete', _authed(_deleteAccount))
      ..get('/v1/records', _authed(_listRecords))
      ..put('/v1/records/<id>', _authed(_putRecord))
      ..delete('/v1/records/<id>', _authed(_deleteRecord))
      ..get('/v1/media', _authed(_listMedia))
      ..head('/v1/media/<id>', _authed(_hasMedia))
      ..put('/v1/media/<id>', _authed(_putMedia))
      ..get('/v1/media/<id>', _authed(_getMedia))
      ..delete('/v1/media/<id>', _authed(_deleteMedia))
      ..get('/v1/devices', _authed(_listDevices))
      ..put('/v1/devices/<id>', _authed(_putDevice));

    return const Pipeline()
        .addMiddleware(_logRequests)
        .addMiddleware(_errors)
        .addHandler(router.call);
  }

  // ── Middleware ───────────────────────────────────────────────────────────

  /// Logs method, path, status and time. Never query strings or bodies.
  Middleware get _logRequests =>
      (inner) => (request) async {
        final watch = Stopwatch()..start();
        final response = await inner(request);
        stdout.writeln(
          '${_clock().toUtc().toIso8601String()} ${request.method} '
          '/${request.url.path} ${response.statusCode} '
          '${watch.elapsedMilliseconds}ms',
        );
        return response;
      };

  Middleware get _errors =>
      (inner) => (request) async {
        try {
          return await inner(request);
        } on ApiError catch (e) {
          return e.toResponse();
        } catch (e, stack) {
          stderr.writeln('Unhandled error: $e\n$stack');
          return _json(500, {'error': 'internal', 'message': 'Server error.'});
        }
      };

  Handler _authed(
    FutureOr<Response> Function(Request request, int userId) handler,
  ) => (Request request) {
    final header = request.headers[HttpHeaders.authorizationHeader] ?? '';
    final token = header.startsWith('Bearer ') ? header.substring(7) : '';
    final userId = token.isEmpty ? null : store.sessionUser(token);
    if (userId == null) {
      throw ApiError(401, 'unauthorized', 'Sign in again.');
    }
    return handler(request.change(context: {'token': token}), userId);
  };

  String _clientIp(Request request) {
    if (config.trustProxy) {
      final forwarded = request.headers['x-forwarded-for'];
      if (forwarded != null && forwarded.isNotEmpty) {
        return forwarded.split(',').first.trim();
      }
    }
    final info = request.context['shelf.io.connection_info'];
    return info is HttpConnectionInfo ? info.remoteAddress.address : 'local';
  }

  Future<Map<String, dynamic>> _body(Request request) async {
    final length = request.contentLength;
    if (length != null && length > maxJsonBytes) {
      throw ApiError(413, 'too_large', 'Request body is too large.');
    }
    final bytes = <int>[];
    await for (final chunk in request.read()) {
      bytes.addAll(chunk);
      if (bytes.length > maxJsonBytes) {
        throw ApiError(413, 'too_large', 'Request body is too large.');
      }
    }
    try {
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, dynamic>) return decoded;
    } on FormatException {
      // * Falls through to the error below.
    }
    throw ApiError(400, 'bad_request', 'Expected a JSON object.');
  }

  T _field<T>(Map<String, dynamic> body, String name) {
    final value = body[name];
    if (value is T) return value;
    throw ApiError(400, 'bad_request', 'Missing or invalid "$name".');
  }

  List<int> _base64Field(
    Map<String, dynamic> body,
    String name, {
    int? length,
  }) {
    try {
      final bytes = base64.decode(_field<String>(body, name));
      if (length == null || bytes.length == length) return bytes;
    } on FormatException {
      // * Falls through.
    }
    throw ApiError(
      400,
      'bad_request',
      '"$name" must be base64'
          '${length == null ? '' : ' of $length bytes'}.',
    );
  }

  String _id(Request request, {bool media = false}) {
    final id = request.params['id'] ?? '';
    final pattern = media ? _mediaIdPattern : _idPattern;
    if (!pattern.hasMatch(id)) {
      throw ApiError(400, 'bad_request', 'Invalid id.');
    }
    return id;
  }

  // ── Server and accounts ──────────────────────────────────────────────────

  bool get _signupOpen => switch (config.mode) {
    ServerMode.single => store.userCount == 0,
    ServerMode.multi => true,
  };

  Response _info(Request request) => _ok({
    'name': 'chirp-journal-server',
    'version': serverVersion,
    'apiVersion': 1,
    'mode': config.mode.name,
    'signupOpen': _signupOpen,
    'signupNeedsCode':
        config.mode == ServerMode.multi && config.signupCode != null,
  });

  /// Key-derivation settings for [username]. Unknown names get stable,
  /// made-up settings, so this doesn't reveal which accounts exist.
  Response _params(Request request) {
    final username = request.url.queryParameters['username'] ?? '';
    final user = store.userByName(username);
    if (user != null) {
      return _ok({'salt': user.salt, 'iterations': user.iterations});
    }
    final fake = Hmac(
      sha256,
      utf8.encode(store.secret),
    ).convert(utf8.encode(username.toLowerCase())).bytes.sublist(0, 16);
    return _ok({'salt': base64.encode(fake), 'iterations': 310000});
  }

  /// The stored form of an auth key. The key is already the output of a
  /// slow KDF, so one SHA-256 with the account's salt is enough.
  static String authHash(String salt, List<int> authKey) =>
      sha256Hex([...utf8.encode(salt), ...authKey]);

  Future<Response> _register(Request request) async {
    final ip = _clientIp(request);
    _limiter.check('signup:$ip');
    final body = await _body(request);
    final username = _field<String>(body, 'username').trim();
    if (!_usernamePattern.hasMatch(username)) {
      throw ApiError(
        400,
        'bad_username',
        'Use 3 to 64 letters, digits or . _ @ + -',
      );
    }
    final authKey = _base64Field(body, 'authKey', length: 32);
    _base64Field(body, 'salt', length: 16);
    final salt = _field<String>(body, 'salt');
    final iterations = _field<int>(body, 'iterations');
    if (iterations < minIterations) {
      throw ApiError(400, 'weak_kdf', 'At least $minIterations iterations.');
    }
    final wrappedKey = _field<String>(body, 'wrappedKey');
    _base64Field(body, 'wrappedKey');
    final deviceName = _deviceName(body);

    if (!_signupOpen) {
      throw ApiError(
        403,
        'signup_closed',
        'This server takes no new accounts.',
      );
    }
    final code = config.signupCode;
    if (config.mode == ServerMode.multi &&
        code != null &&
        body['signupCode'] != code) {
      _limiter.fail('signup:$ip');
      throw ApiError(403, 'bad_signup_code', 'The sign-up code is wrong.');
    }

    final userId = store.createUser(
      username: username,
      salt: salt,
      iterations: iterations,
      authHash: authHash(salt, authKey),
      wrappedKey: wrappedKey,
    );
    if (userId == null) {
      throw ApiError(409, 'username_taken', 'That username is taken.');
    }
    final token = store.createSession(userId, deviceName);
    return _json(201, {'token': token});
  }

  String _deviceName(Map<String, dynamic> body) {
    final name = body['deviceName'];
    if (name is! String || name.isEmpty) return 'Unknown device';
    return name.length > 100 ? name.substring(0, 100) : name;
  }

  User _verify(String username, List<int> authKey, String limitKey) {
    final user = store.userByName(username);
    final ok =
        user != null &&
        _constantTimeEquals(authHash(user.salt, authKey), user.authHash);
    if (!ok) {
      _limiter.fail(limitKey);
      throw ApiError(401, 'bad_credentials', 'Wrong username or password.');
    }
    return user;
  }

  Future<Response> _login(Request request) async {
    final body = await _body(request);
    final username = _field<String>(body, 'username').trim();
    final ip = _clientIp(request);
    _limiter.check('login:$ip');
    _limiter.check('login-user:${username.toLowerCase()}');
    final authKey = _base64Field(body, 'authKey', length: 32);
    final user = _verify(username, authKey, 'login:$ip');
    _limiter.clear('login-user:${username.toLowerCase()}');
    final token = store.createSession(user.id, _deviceName(body));
    return _ok({
      'token': token,
      'username': user.username,
      'wrappedKey': user.wrappedKey,
      'salt': user.salt,
      'iterations': user.iterations,
    });
  }

  Response _logout(Request request, int userId) {
    store.deleteSession(request.context['token'] as String);
    return Response(204);
  }

  /// New password: the app re-wraps the same journal key, so nothing else
  /// changes. Other sessions are signed out.
  Future<Response> _changePassword(Request request, int userId) async {
    final body = await _body(request);
    final user = store.userById(userId)!;
    _limiter.check('password:$userId');
    _verify(
      user.username,
      _base64Field(body, 'currentAuthKey', length: 32),
      'password:$userId',
    );
    final authKey = _base64Field(body, 'authKey', length: 32);
    _base64Field(body, 'salt', length: 16);
    final salt = _field<String>(body, 'salt');
    final iterations = _field<int>(body, 'iterations');
    if (iterations < minIterations) {
      throw ApiError(400, 'weak_kdf', 'At least $minIterations iterations.');
    }
    _base64Field(body, 'wrappedKey');
    store.updateCredentials(
      userId,
      salt: salt,
      iterations: iterations,
      authHash: authHash(salt, authKey),
      wrappedKey: _field<String>(body, 'wrappedKey'),
    );
    store.deleteOtherSessions(userId, request.context['token'] as String);
    return Response(204);
  }

  Future<Response> _deleteAccount(Request request, int userId) async {
    final body = await _body(request);
    final user = store.userById(userId)!;
    _limiter.check('password:$userId');
    _verify(
      user.username,
      _base64Field(body, 'authKey', length: 32),
      'password:$userId',
    );
    store.deleteUser(userId);
    final dir = Directory(_userMediaDir(userId));
    if (await dir.exists()) await dir.delete(recursive: true);
    return Response(204);
  }

  // ── Records ──────────────────────────────────────────────────────────────

  Response _listRecords(Request request, int userId) {
    final since = int.tryParse(request.url.queryParameters['since'] ?? '');
    if (since != null && since > store.maxSeq) {
      // * The server was reset or restored from an older backup.
      throw ApiError(410, 'cursor_expired', 'Start again without "since".');
    }
    final from = since ?? 0;
    final records = store.recordsSince(userId, from, pageSize + 1);
    final more = records.length > pageSize;
    final page = more ? records.sublist(0, pageSize) : records;
    return _ok({
      'records': [for (final r in page) r.toJson()],
      'cursor':
          '${page.isEmpty ? (since == null ? store.maxSeq : from) : page.last.seq}',
      'more': more,
    });
  }

  Future<Response> _putRecord(Request request, int userId) async {
    final id = _id(request);
    final body = await _body(request);
    final stored = store.putRecord(
      userId,
      id,
      _field<int>(body, 'updatedAt'),
      _field<String>(body, 'data'),
    );
    return _ok({'stored': stored});
  }

  Response _deleteRecord(Request request, int userId) {
    store.deleteRecord(userId, _id(request));
    return Response(204);
  }

  // ── Media ────────────────────────────────────────────────────────────────

  String _userMediaDir(int userId) => '${config.dataDir}/media/$userId';

  File _mediaFile(int userId, String id) =>
      File('${_userMediaDir(userId)}/${id.substring(0, 2)}/$id');

  Response _listMedia(Request request, int userId) => _ok({
    'media': [for (final m in store.allMedia(userId)) m.toJson()],
  });

  Response _hasMedia(Request request, int userId) =>
      store.media(userId, _id(request, media: true)) == null
      ? Response.notFound(null)
      : Response.ok(null);

  Future<Response> _putMedia(Request request, int userId) async {
    final id = _id(request, media: true);
    final meta = request.headers['x-chirp-meta'] ?? '';
    if (meta.isEmpty || meta.length > 2048) {
      throw ApiError(400, 'bad_request', 'Missing or too long X-Chirp-Meta.');
    }
    final length = request.contentLength;
    if (length != null && length > config.maxMediaBytes) {
      throw ApiError(413, 'too_large', 'The file is too large.');
    }
    if (store.media(userId, id) != null) {
      await request.read().drain<void>();
      return Response(200);
    }

    final target = _mediaFile(userId, id);
    await target.parent.create(recursive: true);
    final partial = File('${target.path}.${randomToken(6)}.partial');
    final sink = partial.openWrite();
    var size = 0;
    try {
      await for (final chunk in request.read()) {
        size += chunk.length;
        if (size > config.maxMediaBytes) {
          throw ApiError(413, 'too_large', 'The file is too large.');
        }
        sink.add(chunk);
      }
      await sink.close();
      if (length != null && size != length) {
        throw ApiError(400, 'incomplete', 'The upload was cut short.');
      }
      await partial.rename(target.path);
    } catch (_) {
      await sink.close().catchError((_) {});
      if (await partial.exists()) await partial.delete();
      rethrow;
    }
    store.putMedia(userId, id, meta, size);
    return Response(201);
  }

  Response _getMedia(Request request, int userId) {
    final id = _id(request, media: true);
    final media = store.media(userId, id);
    final file = _mediaFile(userId, id);
    if (media == null || !file.existsSync()) {
      throw ApiError(404, 'not_found', 'No such media.');
    }
    return Response.ok(
      file.openRead(),
      headers: {
        HttpHeaders.contentTypeHeader: 'application/octet-stream',
        HttpHeaders.contentLengthHeader: '${media.size}',
      },
    );
  }

  Future<Response> _deleteMedia(Request request, int userId) async {
    final id = _id(request, media: true);
    store.deleteMedia(userId, id);
    final file = _mediaFile(userId, id);
    if (await file.exists()) await file.delete();
    return Response(204);
  }

  // ── Devices ──────────────────────────────────────────────────────────────

  Response _listDevices(Request request, int userId) =>
      _ok({'devices': store.devices(userId)});

  Future<Response> _putDevice(Request request, int userId) async {
    final id = _id(request);
    final body = await _body(request);
    final last = DateTime.tryParse(_field<String>(body, 'lastSyncAt'));
    if (last == null) {
      throw ApiError(400, 'bad_request', '"lastSyncAt" must be an ISO date.');
    }
    store.putDevice(
      userId,
      id,
      _deviceName({'deviceName': body['name']}),
      last.millisecondsSinceEpoch,
    );
    return Response(204);
  }
}

bool _constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}
