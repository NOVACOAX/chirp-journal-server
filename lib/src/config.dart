/// Who may create an account.
enum ServerMode {
  /// One account per server. Sign-up closes once it exists.
  single,

  /// Many accounts. Sign-up is open, or needs [ServerConfig.signupCode].
  multi,
}

/// Server settings, read from environment variables.
class ServerConfig {
  ServerConfig({
    this.host = '0.0.0.0',
    this.port = 8080,
    this.dataDir = '/data',
    this.mode = ServerMode.single,
    this.signupCode,
    this.maxMediaBytes = 2 * 1024 * 1024 * 1024,
    this.trustProxy = false,
    this.webDir = 'web',
  });

  /// | Variable | Default | |
  /// |---|---|---|
  /// | `CHIRP_HOST` | `0.0.0.0` | address to listen on |
  /// | `CHIRP_PORT` | `8080` | |
  /// | `CHIRP_DATA_DIR` | `/data` | database and media |
  /// | `CHIRP_MODE` | `single` | `single` or `multi` |
  /// | `CHIRP_SIGNUP_CODE` | none | multi mode: code needed to sign up |
  /// | `CHIRP_MAX_MEDIA_MB` | `2048` | largest media file |
  /// | `CHIRP_TRUST_PROXY` | `false` | use `X-Forwarded-For` for rate limits |
  factory ServerConfig.fromEnvironment(Map<String, String> env) {
    String? value(String key) {
      final v = env[key]?.trim();
      return v == null || v.isEmpty ? null : v;
    }

    final mode = value('CHIRP_MODE') ?? 'single';
    if (!const ['single', 'multi'].contains(mode)) {
      throw ArgumentError(
        'CHIRP_MODE must be "single" or "multi", not "$mode"',
      );
    }
    return ServerConfig(
      host: value('CHIRP_HOST') ?? '0.0.0.0',
      port: int.parse(value('CHIRP_PORT') ?? '8080'),
      dataDir: value('CHIRP_DATA_DIR') ?? '/data',
      mode: ServerMode.values.byName(mode),
      signupCode: value('CHIRP_SIGNUP_CODE'),
      maxMediaBytes:
          int.parse(value('CHIRP_MAX_MEDIA_MB') ?? '2048') * 1024 * 1024,
      trustProxy: value('CHIRP_TRUST_PROXY') == 'true',
      webDir: value('CHIRP_WEB_DIR') ?? 'web',
    );
  }

  final String host;
  final int port;
  final String dataDir;
  final ServerMode mode;
  final String? signupCode;
  final int maxMediaBytes;
  final bool trustProxy;

  /// The web page's files (index.html, app.js, …).
  final String webDir;
}
