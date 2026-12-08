import 'dart:async';
import 'dart:io';

import 'package:chirp_journal_server/server.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;

/// `server` runs the API. `server healthcheck` checks a running one (used by
/// the Docker health check, so the image needs no curl).
Future<void> main(List<String> args) async {
  final env = {...Platform.environment};
  // * In the Docker image the page sits next to the binary's folder.
  final bundled = '${File(Platform.resolvedExecutable).parent.parent.path}/web';
  if (!env.containsKey('CHIRP_WEB_DIR') && Directory(bundled).existsSync()) {
    env['CHIRP_WEB_DIR'] = bundled;
  }
  final config = ServerConfig.fromEnvironment(env);

  if (args.firstOrNull == 'healthcheck') {
    exit(await _healthcheck(config.port) ? 0 : 1);
  }

  await Directory(config.dataDir).create(recursive: true);
  final store = Store.open('${config.dataDir}/chirp.db');
  final api = Api(store: store, config: config);
  final server = await shelf_io.serve(api.handler, config.host, config.port)
    ..autoCompress = false;

  stdout.writeln(
    'Chirp Journal server $serverVersion listening on '
    '${config.host}:${config.port} (${config.mode.name}-user mode)',
  );
  if (config.mode == ServerMode.multi && config.signupCode == null) {
    stdout.writeln(
      'Warning: anyone who can reach this server can create an account. '
      'Set CHIRP_SIGNUP_CODE to require a code.',
    );
  }

  Future<void> stop(ProcessSignal signal) async {
    stdout.writeln('Stopping ($signal)');
    await server.close();
    store.close();
    exit(0);
  }

  ProcessSignal.sigint.watch().listen(stop);
  if (!Platform.isWindows) ProcessSignal.sigterm.watch().listen(stop);
}

Future<bool> _healthcheck(int port) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 3);
  try {
    final request = await client.get('127.0.0.1', port, '/healthz');
    final response = await request.close().timeout(const Duration(seconds: 3));
    return response.statusCode == 200;
  } catch (_) {
    return false;
  } finally {
    client.close(force: true);
  }
}
