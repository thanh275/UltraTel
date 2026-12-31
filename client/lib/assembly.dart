// Composition for a trusted host. Never import this from capture.dart.
import 'runtime.dart';
import 'shell/policy.dart';

// Immutable values, not values copied out of a widget or a push message.
// The host independently authenticates the current catalog and maintains its
// persistent high-water mark and validity window, including before PIN entry.
typedef PolicyGrant = ({
  String platform,
  String build,
  String minimum,
  String latest,
  int revision,
  Uri address,
  bool update,
  bool mandatory,
  String registration,
  String maintenance,
  DateTime? until,
  String notesVi,
  String notesEn,
  String messageVi,
  String messageEn,
});

abstract interface class TrustedHost {
  // Null when authenticity, environment, platform or freshness is uncertain.
  PolicyGrant? currentGrant();
  // Synchronous ownership transfer. Every acquisition creates fresh components.
  // onClosed is called by device.close() or on final host disconnection. Host
  // owns cleanup on acquisition failure. No unverified events enter onControl.
  // hostClosed is reserved for onClosed, not a remote or platform event.
  Components acquire(
    PolicyGrant grant,
    void Function(String) onControl,
    void Function() onClosed,
  );
  // Recheck grant at OS handoff. Only the exact approved URL; no redirects,
  // arbitrary URI dispatch, user credentials or data from the active session.
  Future<bool> openExact(PolicyGrant grant);
}

final class PlatformProvisioning implements Provisioned {
  final String platform;
  final TrustedHost _host;
  PolicyGrant? _seen;
  Object? _active;
  bool _opening = false;
  final Expando<bool> _devices = Expando<bool>();
  final Expando<bool> _stores = Expando<bool>();
  PlatformProvisioning(this.platform, this._host) {
    if (!const {'IP', 'AN', 'PA', 'TA', 'MC', 'WN', 'WB'}.contains(platform))
      throw ArgumentError('platform');
  }
  Never _deny() => throw StateError('trusted host unavailable');

  PolicyGrant? _live() {
    final g = _host.currentGrant();
    if (g == null ||
        g.platform != platform ||
        g.build != '0.5.0+5' ||
        g.revision <= 0 ||
        g.revision > 9007199254740991 ||
        compareBuild(g.latest, g.minimum) < 0 ||
        g.mandatory != (compareBuild('0.5.0', g.minimum) < 0) ||
        g.update != (compareBuild('0.5.0', g.latest) < 0) ||
        (g.mandatory && !g.update))
      return null;
    final previous = _seen;
    if (previous != null &&
        (g.revision < previous.revision ||
            (g.revision == previous.revision && g != previous)))
      return null;
    if (!const {
          'public',
          'invitation',
          'approval',
          'closed',
        }.contains(g.registration) ||
        !const {'none', 'login', 'registration', 'all'}.contains(g.maintenance))
      return null;
    if ((g.maintenance == 'none') != (g.until == null) ||
        g.until?.isUtc == false ||
        g.notesVi.isEmpty ||
        g.notesEn.isEmpty ||
        (g.maintenance == 'none') != g.messageVi.isEmpty ||
        (g.maintenance == 'none') != g.messageEn.isEmpty)
      return null;
    final uri = g.address;
    if (uri.scheme != 'https' ||
        uri.host.isEmpty ||
        !const String.fromEnvironment('ULTRATEL_RELEASE_HOSTS')
            .split(',')
            .contains(uri.host) ||
        uri.port != 443 ||
        uri.userInfo.isNotEmpty ||
        uri.authority.contains('@') ||
        uri.hasQuery ||
        uri.hasFragment ||
        uri.toString().contains('\\'))
      return null;
    _seen = g;
    return g;
  }

  bool _matches(PolicyGrant g, PublicPolicy p) =>
      g.revision == p.revision &&
      g.minimum == p.minimum &&
      g.latest == p.latest &&
      g.address.toString() == p.download.toString() &&
      g.mandatory == p.mandatory &&
      g.update == p.update &&
      g.registration == p.registration &&
      g.maintenance == p.maintenance &&
      g.until == p.until &&
      g.notesVi == p.notes['vi'] &&
      g.notesEn == p.notes['en'] &&
      g.messageVi == p.message['vi'] &&
      g.messageEn == p.message['en'];

  @override
  bool acceptsPolicy(String target, PublicPolicy policy) {
    if (target != platform) return false;
    final grant = _live();
    return grant != null && _matches(grant, policy);
  }

  @override
  Components connect(
    String target,
    PublicPolicy policy,
    void Function(String) onControl,
  ) {
    if (target != platform ||
        _active != null ||
        policy.stopAll ||
        policy.mandatory)
      _deny();
    final grant = _live();
    if (grant == null || !_matches(grant, policy) || _active != null) _deny();
    final ticket = Object();
    _active = ticket;
    Components? acquired;
    var ready = false;
    var interrupted = false;
    var closed = false;
    try {
      final parts = _host.acquire(
        grant,
        (event) {
          if (!identical(ticket, _active)) return;
          if (!ready) {
            interrupted = true;
            return;
          }
          onControl(event == 'hostClosed' ? 'lock' : event);
        },
        () {
          closed = true;
          if (!identical(ticket, _active)) return;
          if (!ready) {
            // Do not release the slot until acquire has returned and the
            // abandoned components have been accounted for.
            interrupted = true;
            return;
          }
          _active = null;
          onControl('hostClosed');
        },
      );
      acquired = parts;
      if (_devices[parts.device] == true || _stores[parts.data] == true)
        _deny();
      _devices[parts.device] = true;
      _stores[parts.data] = true;
      if (closed ||
          !parts.device.online ||
          _live() != grant ||
          !identical(ticket, _active) ||
          interrupted)
        _deny();
      ready = true;
      return parts;
    } catch (_) {
      if (identical(ticket, _active)) {
        _active = null;
        if (acquired != null) {
          try {
            acquired.data.cancelAll();
          } finally {
            try {
              acquired.device.invalidateInput();
            } finally {
              if (!closed) acquired.device.close();
            }
          }
        }
      }
      rethrow;
    }
  }

  // Upgrade precedes connect; never depend on an active private session here.
  @override
  bool approvedDownload(Uri url) {
    final grant = _live();
    return grant != null &&
        grant.update &&
        grant.address.toString() == url.toString();
  }

  @override
  Future<bool> openDownload(Uri url) async {
    if (_opening) return false;
    _opening = true;
    try {
      final grant = _live();
      if (grant == null ||
          !grant.update ||
          grant.address.toString() != url.toString())
        return false;
      return await _host.openExact(grant);
    } finally {
      _opening = false;
    }
  }
}

// Entry only for a host that actually possesses the required capabilities.
void startTrustedClient(String platform, TrustedHost host) {
  runProvisioned(PlatformProvisioning(platform, host));
}
