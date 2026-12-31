// This library is not linked into the illustration entry point.
import 'assembly.dart';
import 'runtime.dart';

// Only the protected deployment adapter may produce this snapshot. The adapter
// verifies the independent signed catalog, origin, environment and trusted time,
// and synchronously commits its durable revision floor before returning. It must
// recheck on each call, including after sleep. A public HTTP response is NOT proof.
typedef CatalogReceipt = ({
  PolicyGrant grant,
  Uri origin,
  String environment,
  int committedRevision,
  DateTime notBefore,
  DateTime expires,
  DateTime trustedNow,
});

enum ControlEvent {
  revoked,
  remote,
  policy,
  changed,
  offline,
  online,
  lock,
  logout,
  refresh,
}

// All values are supplied as capabilities, never deserialized from the UI.
// The protected factory rechecks the receipt at handoff, creates fresh resources,
// owns failed acquisitions and calls ended synchronously on terminal close.
final class Installation {
  final String platform, environment;
  final Uri origin;
  final CatalogReceipt? Function() verified;
  final Components Function(
    CatalogReceipt,
    void Function(ControlEvent),
    void Function(),
  )
  bind;
  // OS side must revalidate again before opening, without redirects.
  final Future<bool> Function(CatalogReceipt) deliver;
  Installation({
    required this.platform,
    required this.environment,
    required this.origin,
    required this.verified,
    required this.bind,
    required this.deliver,
  });
}

// This is a second, process-local fence, never the durable trust anchor.
final class CatalogHost implements TrustedHost {
  final Installation _installation;
  PolicyGrant? _accepted;
  DateTime? _last;
  bool _checking = false;
  CatalogHost(this._installation);

  CatalogReceipt? _read() {
    if (_checking) return null;
    _checking = true;
    try {
      final source = _installation;
      final r = source.verified();
      if (r == null ||
          source.environment.isEmpty ||
          r.environment != source.environment ||
          r.origin != source.origin ||
          r.origin.scheme != 'https' ||
          r.origin.port != 443 ||
          r.origin.host.isEmpty ||
          r.origin.authority.contains('@') ||
          r.origin.hasQuery ||
          r.origin.hasFragment ||
          !{'', '/'}.contains(r.origin.path) ||
          r.origin.toString() != const String.fromEnvironment('ULTRATEL_API') ||
          !r.notBefore.isUtc ||
          !r.expires.isUtc ||
          !r.trustedNow.isUtc ||
          r.trustedNow.isBefore(r.notBefore) ||
          !r.trustedNow.isBefore(r.expires) ||
          (_last != null && r.trustedNow.isBefore(_last!)))
        return null;
      final grant = r.grant;
      final prior = _accepted;
      if (grant.platform != source.platform ||
          grant.build != '0.5.0+5' ||
          grant.revision <= 0 ||
          grant.revision > 9007199254740991 ||
          grant.revision != r.committedRevision ||
          (prior != null &&
              (grant.revision < prior.revision ||
                  (grant.revision == prior.revision && grant != prior))))
        return null;
      _accepted = grant;
      _last = r.trustedNow;
      return r;
    } catch (_) {
      return null;
    } finally {
      _checking = false;
    }
  }

  @override
  PolicyGrant? currentGrant() => _read()?.grant;

  @override
  Components acquire(
    PolicyGrant grant,
    void Function(String) onControl,
    void Function() onClosed,
  ) {
    final receipt = _read();
    if (receipt == null ||
        receipt.grant != grant ||
        grant.mandatory ||
        grant.maintenance == 'all') {
      throw StateError('no current grant');
    }
    var closed = false;
    return _installation.bind(
      receipt,
      (event) {
        if (!closed) onControl(event.name);
      },
      () {
        if (closed) return;
        closed = true;
        onClosed();
      },
    );
  }

  @override
  Future<bool> openExact(PolicyGrant grant) async {
    final r = _read();
    if (r == null || r.grant != grant || !grant.update) return false;
    try {
      return await _installation.deliver(r);
    } catch (_) {
      return false;
    }
  }
}
