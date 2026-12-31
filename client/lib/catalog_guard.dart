import 'installed.dart';

/// The trusted embedder must authenticate exact signatures and trusted time
/// on every commit and read, independently enforce a durable revision CAS,
/// and revalidate at OS dispatch without redirects. This fence is process-local.
final class CatalogGuard {
  final String platform, environment;
  final Uri origin;
  final DateTime Function() _now;
  final bool Function() _authority;
  final CatalogReceipt? Function() _commit, _read;
  final Future<bool> Function(CatalogReceipt, String) _deliver;
  DateTime? _clock, _trusted, _first;
  CatalogReceipt? _floor;
  bool _closed = false, _busy = false, _opening = false, _ready = false;

  CatalogGuard({
    required this.platform,
    required this.environment,
    required this.origin,
    required DateTime Function() now,
    required bool Function() authority,
    required CatalogReceipt? Function() commit,
    required CatalogReceipt? Function() read,
    required Future<bool> Function(CatalogReceipt, String) deliver,
  }) : _now = now,
       _authority = authority,
       _commit = commit,
       _read = read,
       _deliver = deliver;

  void close() => _closed = true;

  T _guard<T>(T denied, T Function() action) {
    if (_busy) close();
    if (_closed) return denied;
    _busy = true;
    try {
      final result = action();
      return _closed ? denied : result;
    } catch (_) {
      close();
      return denied;
    } finally {
      _busy = false;
    }
  }

  bool _https(Uri uri) =>
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.port == 443 &&
      uri.userInfo.isEmpty &&
      !uri.authority.contains('@') &&
      !uri.hasQuery &&
      !uri.hasFragment &&
      !uri.toString().contains('\\');

  bool _live() {
    const api = String.fromEnvironment('ULTRATEL_API');
    if (_closed ||
        !const {'IP', 'AN', 'PA', 'TA', 'MC', 'WN', 'WB'}.contains(platform) ||
        !RegExp(r'^[A-Za-z0-9][A-Za-z0-9_-]*$').hasMatch(environment) ||
        !_https(origin) ||
        (origin.path.isNotEmpty && origin.path != '/') ||
        origin.toString() != api ||
        !_authority() ||
        _closed) {
      close();
      return false;
    }
    final time = _now();
    if (_closed || !time.isUtc || (_clock != null && time.isBefore(_clock!))) {
      close();
      return false;
    }
    _clock = time;
    return true;
  }

  bool current() => _guard<bool>(false, () {
    if (!_live()) return false;
    final floor = _floor;
    return floor == null || (_ready && _clock!.isBefore(floor.expires));
  });

  bool _valid(CatalogReceipt r) {
    final g = r.grant;
    final uri = g.address;
    final none = g.maintenance == 'none';
    return r.origin == origin &&
        r.origin.toString() == origin.toString() &&
        r.environment == environment &&
        g.platform == platform &&
        g.build == '0.5.0+5' &&
        g.revision >= 1 &&
        g.revision <= 9007199254740991 &&
        g.revision == r.committedRevision &&
        r.notBefore.isUtc &&
        r.expires.isUtc &&
        r.trustedNow.isUtc &&
        !r.trustedNow.isBefore(r.notBefore) &&
        !r.trustedNow.isAfter(_clock!) &&
        _clock!.isBefore(r.expires) &&
        (!g.mandatory || g.update) &&
        const {'public', 'invitation', 'approval', 'closed'}.contains(g.registration) &&
        const {'none', 'login', 'registration', 'all'}.contains(g.maintenance) &&
        none == (g.until == null) &&
        g.until?.isUtc != false &&
        g.notesVi.isNotEmpty &&
        g.notesEn.isNotEmpty &&
        none == g.messageVi.isEmpty &&
        none == g.messageEn.isEmpty &&
        _https(uri) &&
        const String.fromEnvironment('ULTRATEL_RELEASE_HOSTS')
            .split(',')
            .contains(uri.host) &&
        uri.normalizePath().toString() == uri.toString() &&
        !uri.pathSegments.any((s) =>
            s == '.' || s == '..' || s.contains('/') || s.contains('\\') ||
            RegExp(r'%(?:2e|2f|5c|25)', caseSensitive: false).hasMatch(s));
  }

  bool _same(CatalogReceipt a, CatalogReceipt b) =>
      a.grant == b.grant &&
      a.grant.address.toString() == b.grant.address.toString() &&
      a.grant.until?.isUtc == b.grant.until?.isUtc &&
      a.origin == b.origin &&
      a.origin.toString() == b.origin.toString() &&
      a.environment == b.environment &&
      a.committedRevision == b.committedRevision &&
      a.notBefore == b.notBefore &&
      a.expires == b.expires;

  bool _accept(CatalogReceipt r) {
    if (!_valid(r) || (_trusted != null && r.trustedNow.isBefore(_trusted!))) {
      return false;
    }
    _trusted = r.trustedNow;
    return true;
  }

  CatalogReceipt? verifyAndCommit() => _guard<CatalogReceipt?>(null, () {
    if (!_live()) return null;
    _ready = false;
    final candidate = _commit();
    if (!_live() || candidate == null || !_accept(candidate)) return null;
    final previous = _floor;
    if (previous != null &&
        (candidate.committedRevision < previous.committedRevision ||
            (candidate.committedRevision == previous.committedRevision &&
                !_same(candidate, previous)))) {
      return null;
    }
    if (previous == null || candidate.committedRevision > previous.committedRevision) {
      _first = candidate.trustedNow;
    }
    _floor = candidate;
    return _authenticate(candidate);
  });

  CatalogReceipt? _authenticate(CatalogReceipt expected) {
    if (_closed) return null;
    final durable = _read();
    if (!_live() || durable == null || !_accept(durable) || !_same(durable, expected)) {
      _ready = false;
      return null;
    }
    _floor = durable;
    _ready = true;
    return durable;
  }

  CatalogReceipt? _readBack() {
    final floor = _floor;
    if (!_ready || floor == null || !_live() || !_valid(floor)) return null;
    return _authenticate(floor);
  }

  CatalogReceipt? readBack() => _guard<CatalogReceipt?>(null, _readBack);

  bool _matches(CatalogReceipt receipt) {
    final floor = _floor;
    if (!_ready || floor == null || !_same(receipt, floor) ||
        receipt.trustedNow.isBefore(_first!) ||
        receipt.trustedNow.isAfter(floor.trustedNow)) return false;
    return _readBack() != null && _valid(receipt);
  }

  bool matches(CatalogReceipt receipt) =>
      _guard<bool>(false, () => _matches(receipt));

  Future<bool> handoffExact(CatalogReceipt receipt, String url) async {
    if (_busy) close();
    if (_closed || _opening) return false;
    _opening = true;
    try {
      final pending = _guard<Future<bool>?>(null, () {
        if (!receipt.grant.update || receipt.grant.address.toString() != url ||
            !_matches(receipt) || _closed) return null;
        return _deliver(receipt, url);
      });
      if (pending == null) return false;
      final delivered = await pending;
      return matches(receipt) && delivered;
    } catch (_) {
      close();
      return false;
    } finally {
      _opening = false;
    }
  }
}
