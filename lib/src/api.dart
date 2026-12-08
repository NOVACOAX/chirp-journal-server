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

// * Usernames can be email addresses, so the app can use the same email and
// * password as a Firebase account.
final _usernamePattern = RegExp(r"^[A-Za-z0-9._@+'-]{3,254}$");

/// What an API key can be allowed to do. Sessions can do everything.
const apiScopes = {
  'records:read',
  'records:read-locked',
  'records:write',
  'media:read',
  'media:write',
  'profile:read',
};

/// Who is calling: a signed-in session, or an API key with [scopes].
class Principal {
  Principal.session(this.userId, this.token) : apiKey = null, scopes = null;
  Principal.apiKey(this.userId, ApiKey this.apiKey)
    : token = null,
      scopes = apiKey.scopes;

  final int userId;
  final String? token;
  final ApiKey? apiKey;
  final Set<String>? scopes;

  bool get isSession => apiKey == null;
  bool allows(String scope) => scopes == null || scopes!.contains(scope);

  /// Whether this caller may see and change entries locked in the app's
  /// vault. Sessions can; API keys need `records:read-locked`.
  bool get seesLocked => allows('records:read-locked');
}

final _idPattern = RegExp(r'^[A-Za-z0-9._:-]{1,200}$');
final _mediaIdPattern = RegExp(r'^[0-9a-f]{64}$');
final _deviceIdPattern = RegExp(r'^[0-9a-f]{16,64}$');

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
      ..get('/', (Request r) => _web('index.html'))
      ..get('/<file>', (Request r, String file) => _web(file))
      ..get('/v1/info', _info)
      ..get('/v1/auth/params', _params)
      ..post('/v1/auth/register', _register)
      ..post('/v1/auth/login', _login)
      ..post('/v1/auth/logout', _authed(_logout))
      ..put('/v1/auth/password', _authed(_changePassword))
      ..put('/v1/auth/session', _authed(_putSession))
      ..get('/v1/account', _authed(_account))
      ..post('/v1/account/delete', _authed(_deleteAccount))
      ..get('/v1/profile', _authed(_getProfile, scope: 'profile:read'))
      ..put('/v1/profile', _authed(_putProfile))
      ..get('/v1/sessions', _authed(_listSessions))
      ..delete('/v1/sessions/<id>', _authed(_deleteSession))
      ..get('/v1/keys', _authed(_listKeys))
      ..post('/v1/keys', _authed(_createKey))
      ..delete('/v1/keys/<id>', _authed(_deleteKey))
      ..get('/v1/keys/self', _apiKeySelf)
      ..get('/v1/records', _authed(_listRecords, scope: 'records:read'))
      ..put('/v1/records/<id>', _authed(_putRecord, scope: 'records:write'))
      ..delete(
        '/v1/records/<id>',
        _authed(_deleteRecord, scope: 'records:write'),
      )
      ..get('/v1/media', _authed(_listMedia, scope: 'media:read'))
      ..head('/v1/media/<id>', _authed(_hasMedia, scope: 'media:read'))
      ..put('/v1/media/<id>', _authed(_putMedia, scope: 'media:write'))
      ..get('/v1/media/<id>', _authed(_getMedia, scope: 'media:read'))
      ..delete('/v1/media/<id>', _authed(_deleteMedia, scope: 'media:write'))
      ..get('/v1/devices', _authed(_listDevices))
      ..put('/v1/devices/<id>', _authed(_putDevice))
      ..delete('/v1/devices/<id>', _authed(_deleteDevice))
      ..get('/v1/admin/users', _authed(_adminUsers, admin: true))
      ..patch('/v1/admin/users/<id>', _authed(_adminUpdateUser, admin: true))
      ..delete('/v1/admin/users/<id>', _authed(_adminDeleteUser, admin: true))
      ..post(
        '/v1/admin/users/<id>/signout',
        _authed(_adminSignOutUser, admin: true),
      )
      ..get('/v1/admin/settings', _authed(_adminSettings, admin: true))
      ..put('/v1/admin/settings', _authed(_adminPutSettings, admin: true));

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

  /// Who sent [request]: a session token, or an API key
  /// (`cjk_<id>.<auth part>`; the key's third part stays with the caller).
  Principal? _principal(Request request) {
    final header = request.headers[HttpHeaders.authorizationHeader] ?? '';
    final token = header.startsWith('Bearer ') ? header.substring(7) : '';
    if (token.isEmpty) return null;
    if (token.startsWith('cjk_')) {
      final parts = token.substring(4).split('.');
      if (parts.length < 2) return null;
      final key = store.verifyApiKey(
        parts[0],
        sha256Hex(utf8.encode(parts[1])),
      );
      return key == null ? null : Principal.apiKey(key.userId, key);
    }
    final userId = store.sessionUser(token);
    return userId == null ? null : Principal.session(userId, token);
  }

  /// Runs [handler] for a signed-in caller. API keys may call it only when
  /// it has a [scope] they were given; with [admin], only admins' sessions.
  Handler _authed(
    FutureOr<Response> Function(Request request, int userId) handler, {
    String? scope,
    bool admin = false,
  }) => (Request request) {
    final principal = _principal(request);
    if (principal == null) {
      throw ApiError(401, 'unauthorized', 'Sign in again.');
    }
    if (!principal.isSession && (scope == null || !principal.allows(scope))) {
      throw ApiError(403, 'forbidden', 'This API key may not do that.');
    }
    if (admin && !(store.userById(principal.userId)?.isAdmin ?? false)) {
      throw ApiError(403, 'not_admin', 'Only server admins may do that.');
    }
    return handler(
      request.change(
        context: {'token': principal.token ?? '', 'principal': principal},
      ),
      principal.userId,
    );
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

  // ── Web page ─────────────────────────────────────────────────────────────

  static const _webFiles = {
    'index.html': 'text/html; charset=utf-8',
    'app.js': 'text/javascript; charset=utf-8',
    'crypto.js': 'text/javascript; charset=utf-8',
    'style.css': 'text/css; charset=utf-8',
  };

  Response _web(String name) {
    final type = _webFiles[name];
    final file = File('${config.webDir}/$name');
    if (type == null || !file.existsSync()) return Response.notFound(null);
    return Response.ok(
      file.readAsBytesSync(),
      headers: {
        HttpHeaders.contentTypeHeader: type,
        HttpHeaders.cacheControlHeader: 'no-cache',
        'content-security-policy':
            "default-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'x-frame-options': 'DENY',
      },
    );
  }

  // ── Server and accounts ──────────────────────────────────────────────────

  /// `open`, `code` or `closed`. Admins can set it; otherwise it follows
  /// `CHIRP_SIGNUP_CODE`. Single-user mode closes after the first account.
  String get _signupPolicy {
    if (config.mode == ServerMode.single) {
      return store.userCount == 0 ? 'open' : 'closed';
    }
    final set = store.setting('signup');
    if (set != null) return set;
    return config.signupCode != null ? 'code' : 'open';
  }

  String? get _signupCode => store.setting('signupCode') ?? config.signupCode;

  bool get _signupOpen => _signupPolicy != 'closed';

  Response _info(Request request) => _ok({
    'name': 'chirp-journal-server',
    'version': serverVersion,
    'apiVersion': 1,
    // * Records carry a "locked" flag, and API keys see locked ones only
    // * with records:read-locked.
    // * "device-sessions": sign-ins can name the app install (deviceId), and
    // * an install keeps one session.
    'features': ['locked-records', 'device-sessions'],
    'mode': config.mode.name,
    'signupOpen': _signupOpen,
    'signupNeedsCode': _signupPolicy == 'code',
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
        'Use your email address, or 3 or more letters, digits or . _ @ + -',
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
    final code = _signupCode;
    if (_signupPolicy == 'code' &&
        (code == null || !constantTimeEquals('${body['signupCode']}', code))) {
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
    final token = store.createSession(
      userId,
      deviceName,
      deviceId: _deviceId(body),
    );
    return _json(201, {'token': token});
  }

  String _deviceName(Map<String, dynamic> body) {
    final name = body['deviceName'];
    if (name is! String || name.isEmpty) return 'Unknown device';
    return name.length > 100 ? name.substring(0, 100) : name;
  }

  /// The app install signing in, if it said. Optional, so older apps and
  /// the web page (which signs in once per tab) keep working.
  String? _deviceId(Map<String, dynamic> body) {
    final id = body['deviceId'];
    if (id == null) return null;
    if (id is! String || !_deviceIdPattern.hasMatch(id)) {
      throw ApiError(
        400,
        'bad_request',
        '"deviceId" must be 16 to 64 hex digits.',
      );
    }
    return id;
  }

  User _verify(String username, List<int> authKey, String limitKey) {
    final user = store.userByName(username);
    final ok =
        user != null &&
        constantTimeEquals(authHash(user.salt, authKey), user.authHash);
    if (!ok) {
      _limiter.fail(limitKey);
      throw ApiError(401, 'bad_credentials', 'Wrong username or password.');
    }
    if (user.disabled) {
      throw ApiError(403, 'account_disabled', 'This account is disabled.');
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
    final token = store.createSession(
      user.id,
      _deviceName(body),
      deviceId: _deviceId(body),
    );
    return _ok({
      'token': token,
      'username': user.username,
      'isAdmin': user.isAdmin,
      'wrappedKey': user.wrappedKey,
      'salt': user.salt,
      'iterations': user.iterations,
    });
  }

  Response _logout(Request request, int userId) {
    store.deleteSession(request.context['token'] as String);
    return Response(204);
  }

  /// Names the app install this session belongs to, for sessions made
  /// before sign-ins could say. Ends that install's other sessions.
  Future<Response> _putSession(Request request, int userId) async {
    final body = await _body(request);
    final deviceId = _deviceId(body);
    if (deviceId == null) {
      throw ApiError(400, 'bad_request', '"deviceId" is required.');
    }
    store.setSessionDevice(
      userId,
      request.context['token'] as String,
      deviceId,
      _deviceName(body),
    );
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

  // ── Account, profile, sessions ───────────────────────────────────────────

  Response _account(Request request, int userId) {
    final user = store.userById(userId)!;
    final principal = request.context['principal'] as Principal;
    return _ok({
      'id': user.id,
      'username': user.username,
      'isAdmin': user.isAdmin,
      'session': principal.token == null
          ? null
          : Store.sessionId(principal.token!),
    });
  }

  /// The app's encrypted profile, or null.
  Response _getProfile(Request request, int userId) =>
      _ok({'data': store.userById(userId)!.profile});

  Future<Response> _putProfile(Request request, int userId) async {
    final body = await _body(request);
    final data = body['data'];
    if (data != null && (data is! String || data.length > 1024 * 1024)) {
      throw ApiError(400, 'bad_request', '"data" must be text under 1 MiB.');
    }
    store.setProfile(userId, data as String?);
    return Response(204);
  }

  Response _listSessions(Request request, int userId) =>
      _ok({'sessions': store.sessions(userId)});

  Response _deleteSession(Request request, int userId) {
    if (!store.deleteSessionById(userId, request.params['id'] ?? '')) {
      throw ApiError(404, 'not_found', 'No such session.');
    }
    return Response(204);
  }

  // ── API keys ─────────────────────────────────────────────────────────────

  Response _listKeys(Request request, int userId) => _ok({
    'keys': [for (final k in store.apiKeys(userId)) k.toJson()],
    'scopes': apiScopes.toList()..sort(),
  });

  /// The app or web page makes the key's two secret parts. It sends only the
  /// auth part and the journal key wrapped with the other part.
  Future<Response> _createKey(Request request, int userId) async {
    final body = await _body(request);
    final name = _field<String>(body, 'name').trim();
    if (name.isEmpty || name.length > 100) {
      throw ApiError(
        400,
        'bad_request',
        'Name the key (up to 100 characters).',
      );
    }
    final scopes = _field<List<dynamic>>(body, 'scopes').cast<Object?>();
    if (scopes.isEmpty || !scopes.every((s) => apiScopes.contains(s))) {
      throw ApiError(400, 'bad_scopes', 'Scopes must be some of $apiScopes.');
    }
    if (scopes.contains('records:read-locked') &&
        !scopes.contains('records:read')) {
      throw ApiError(
        400,
        'bad_scopes',
        'records:read-locked needs records:read too.',
      );
    }
    final secret = _field<String>(body, 'authSecret');
    if (!RegExp(r'^[A-Za-z0-9_-]{43,}$').hasMatch(secret)) {
      throw ApiError(400, 'bad_request', '"authSecret" must be 32+ bytes.');
    }
    _base64Field(body, 'wrappedKey');
    if (store.apiKeys(userId).length >= 50) {
      throw ApiError(409, 'too_many_keys', 'Delete some API keys first.');
    }
    final id = randomToken(9).replaceAll(RegExp('[-_]'), 'x');
    store.createApiKey(
      id: id,
      userId: userId,
      name: name,
      scopes: scopes.cast<String>().toSet(),
      authHash: sha256Hex(utf8.encode(secret)),
      wrappedKey: _field<String>(body, 'wrappedKey'),
    );
    return _json(201, {'id': id});
  }

  Response _deleteKey(Request request, int userId) {
    if (!store.deleteApiKey(userId, request.params['id'] ?? '')) {
      throw ApiError(404, 'not_found', 'No such key.');
    }
    return Response(204);
  }

  /// For the app holding an API key: its scopes and wrapped journal key.
  Response _apiKeySelf(Request request) {
    final principal = _principal(request);
    final key = principal?.apiKey;
    if (key == null) {
      throw ApiError(401, 'unauthorized', 'Send an API key.');
    }
    return _ok({...key.toJson(), 'wrappedKey': key.wrappedKey});
  }

  // ── Admin ────────────────────────────────────────────────────────────────

  Response _adminUsers(Request request, int userId) =>
      _ok({'users': store.userSummaries()});

  User _targetUser(Request request) {
    final id = int.tryParse(request.params['id'] ?? '');
    final user = id == null ? null : store.userById(id);
    if (user == null) throw ApiError(404, 'not_found', 'No such user.');
    return user;
  }

  void _keepAnAdmin(User target) {
    if (target.isAdmin && !target.disabled && store.adminCount <= 1) {
      throw ApiError(
        409,
        'last_admin',
        'Make someone else an admin first: a server needs one.',
      );
    }
  }

  Future<Response> _adminUpdateUser(Request request, int userId) async {
    final target = _targetUser(request);
    final body = await _body(request);
    final admin = body['isAdmin'], disabled = body['disabled'];
    if ((admin != null && admin is! bool) ||
        (disabled != null && disabled is! bool)) {
      throw ApiError(400, 'bad_request', 'isAdmin and disabled are booleans.');
    }
    if (admin == false || disabled == true) _keepAnAdmin(target);
    if (admin is bool) store.setAdmin(target.id, admin);
    if (disabled is bool) store.setDisabled(target.id, disabled);
    return Response(204);
  }

  Future<Response> _adminDeleteUser(Request request, int userId) async {
    final target = _targetUser(request);
    if (target.id == userId) {
      throw ApiError(
        409,
        'delete_self',
        'Delete your own account from the account page.',
      );
    }
    _keepAnAdmin(target);
    store.deleteUser(target.id);
    final dir = Directory(_userMediaDir(target.id));
    if (await dir.exists()) await dir.delete(recursive: true);
    return Response(204);
  }

  Response _adminSignOutUser(Request request, int userId) {
    store.deleteAllSessions(_targetUser(request).id);
    return Response(204);
  }

  Response _adminSettings(Request request, int userId) {
    final users = store.userSummaries();
    return _ok({
      'version': serverVersion,
      'mode': config.mode.name,
      'signup': _signupPolicy,
      'signupCode': _signupCode,
      'users': users.length,
      'databaseBytes': store.databaseBytes,
      'mediaBytes': users.fold<int>(0, (n, u) => n + (u['mediaBytes'] as int)),
      'maxMediaMb': config.maxMediaBytes ~/ (1024 * 1024),
    });
  }

  Future<Response> _adminPutSettings(Request request, int userId) async {
    if (config.mode == ServerMode.single) {
      throw ApiError(
        409,
        'single_mode',
        'Set CHIRP_MODE=multi to let more people sign up.',
      );
    }
    final body = await _body(request);
    final signup = body['signup'];
    if (signup is! String ||
        !const ['open', 'code', 'closed'].contains(signup)) {
      throw ApiError(400, 'bad_request', 'signup is open, code or closed.');
    }
    final code = body['signupCode'];
    if (signup == 'code' && (code is! String || code.trim().length < 6)) {
      throw ApiError(
        400,
        'bad_request',
        'Use a sign-up code of 6+ characters.',
      );
    }
    store.setSetting('signup', signup);
    if (code is String && code.trim().isNotEmpty) {
      store.setSetting('signupCode', code.trim());
    }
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
    final records = store.recordsSince(
      userId,
      from,
      pageSize + 1,
      withLocked: _principalOf(request).seesLocked,
    );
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
    final locked = body['locked'];
    if (locked != null && locked is! bool) {
      throw ApiError(400, 'bad_request', '"locked" must be true or false.');
    }
    _guardLocked(request, userId, id);
    final stored = store.putRecord(
      userId,
      id,
      _field<int>(body, 'updatedAt'),
      _field<String>(body, 'data'),
      locked: locked as bool?,
    );
    return _ok({'stored': stored});
  }

  Principal _principalOf(Request request) =>
      request.context['principal']! as Principal;

  /// API keys that can't read locked entries can't change or delete them
  /// either, or they could unlock one by writing over it.
  void _guardLocked(Request request, int userId, String id) {
    if (_principalOf(request).seesLocked) return;
    if (store.recordLocked(userId, id)) {
      throw ApiError(403, 'locked', 'This API key may not change that entry.');
    }
  }

  Response _deleteRecord(Request request, int userId) {
    final id = _id(request);
    _guardLocked(request, userId, id);
    store.deleteRecord(userId, id);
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

  /// Forgets a phone that no longer syncs, so it stops showing and stops
  /// holding up tombstone purges. It comes back if it syncs again.
  Response _deleteDevice(Request request, int userId) {
    if (!store.deleteDevice(userId, _id(request))) {
      throw ApiError(404, 'not_found', 'No such device.');
    }
    return Response(204);
  }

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
