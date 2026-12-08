import 'api.dart';

/// Slows down password guessing: after [maxFailures] failures for a key
/// within [window], that key is refused until the window passes.
class RateLimiter {
  RateLimiter({
    this.maxFailures = 10,
    this.window = const Duration(minutes: 15),
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  final int maxFailures;
  final Duration window;
  final DateTime Function() _clock;
  final _failures = <String, List<DateTime>>{};

  List<DateTime> _recent(String key) {
    final cutoff = _clock().subtract(window);
    final list = _failures[key];
    if (list == null) return const [];
    list.removeWhere((t) => t.isBefore(cutoff));
    if (list.isEmpty) _failures.remove(key);
    return list;
  }

  /// Throws 429 when [key] has failed too often.
  void check(String key) {
    if (_recent(key).length >= maxFailures) {
      throw ApiError(429, 'rate_limited', 'Too many attempts. Wait a while.');
    }
  }

  void fail(String key) {
    (_failures[key] ??= []).add(_clock());
    // * Keep memory bounded if someone sprays many keys.
    if (_failures.length > 10000) {
      _failures.keys.toList().forEach(_recent);
    }
  }

  void clear(String key) => _failures.remove(key);
}
