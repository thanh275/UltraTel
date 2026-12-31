import 'active_bundle.dart' show ActiveBundle;
import 'alerts/mobile_wake.dart' show WakeAuthority;
import 'installed_release.dart' show MobileOptions, ReleasePins;
import 'shell/brand.dart' show brandIdentityCode;
import 'signed_mobile.dart' show MobileIssuer;
import 'signed_workspace.dart' show WorkspaceIssuer;
import 'start_chat.dart' show ChatRelease, startSignedChat;
import 'sync/events.dart' show EventAuthority;

/// Transfers exclusive ownership from an authenticated in-process launcher.
/// The owner pins all immutable inputs, verifies signatures and monotonic
/// freshness through every use and commit, and signals any loss immediately,
/// even during registration. owns verifies the exact live ticket and bundle
/// by identity. Factories enforce that lease throughout each service's life.
/// The owner cleans up partial allocations and retires issuers on close.
/// Callbacks are synchronous and must not reenter except for revocation.
final class DeployedChat implements ChatRelease {
  @override
  final String platform;
  @override
  final String environment;
  @override
  final Uri origin;
  @override
  final MobileOptions? mobile;
  @override
  final MobileIssuer? phoneIssuer;
  @override
  final WorkspaceIssuer? workspaceIssuer;

  final bool Function() _current;
  final bool Function(Object, ActiveBundle) _owns;
  final EventAuthority Function(Object, ActiveBundle) _events;
  final WakeAuthority Function(Object, ActiveBundle) _wake;
  final void Function() _close;
  final _listeners = <Object, void Function()>{};
  static final _claimed = Expando<bool>();
  final _eventTickets = Expando<bool>();
  final _wakeTickets = Expando<bool>();
  void Function()? _detach;
  bool _closed = false;
  bool _busy = false;
  bool _notifying = false;
  bool _launched = false;

  DeployedChat({
    required this.platform,
    required this.environment,
    required this.origin,
    required this.mobile,
    required this.phoneIssuer,
    required this.workspaceIssuer,
    required bool Function() current,
    required void Function() Function(void Function() revoked) observe,
    required bool Function(Object ticket, ActiveBundle bundle) owns,
    required EventAuthority Function(Object ticket, ActiveBundle bundle) events,
    required WakeAuthority Function(Object ticket, ActiveBundle bundle) wake,
    required void Function() close,
  })  : _current = current,
        _owns = owns,
        _events = events,
        _wake = wake,
        _close = close {
    try {
      _busy = true;
      final detach = observe(this.close);
      if (_closed) {
        _safe(detach);
        throw StateError('Unavailable');
      }
      _detach = detach;
      _busy = false;
      ReleasePins(this, platform);
      if (!this.current()) throw StateError('Unavailable');
    } catch (_) {
      this.close();
      throw StateError('Unavailable');
    }
  }

  static void _safe(void Function() action) {
    try {
      action();
    } catch (_) {}
  }

  void _require(bool valid) {
    if (_closed || !valid) throw StateError('Unavailable');
  }

  void _check() {
    _require(brandIdentityCode == 'A-2-G2');
    _require(_current());
    final phone = phoneIssuer;
    final workspace = workspaceIssuer;
    final handset = platform == 'IP' || platform == 'AN';
    _require(handset == (phone != null) &&
        handset != (workspace != null) &&
        (handset || platform == 'TA' || platform == 'PA') == (mobile != null));
    if (phone != null) {
      _require(phone.platform == platform);
      _require(phone.environment == environment);
      _require(phone.origin.toString() == origin.toString());
    } else {
      _require(workspace!.platform == platform);
      _require(workspace.environment == environment);
      _require(workspace.origin.toString() == origin.toString());
    }
    _require(_current());
  }

  T _guard<T>(T Function() action) {
    if (_closed || _busy) {
      close();
      throw StateError('Unavailable');
    }
    _busy = true;
    try {
      final result = action();
      _require(true);
      return result;
    } catch (_) {
      close();
      throw StateError('Unavailable');
    } finally {
      _busy = false;
    }
  }

  @override
  bool current() {
    try {
      _guard<void>(_check);
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  void Function() watch(void Function() revoked) {
    if (_closed) {
      if (_notifying) throw StateError('Unavailable');
      _notifying = true;
      try {
        _safe(revoked);
      } finally {
        _notifying = false;
      }
      return () {};
    }
    final key = Object();
    _listeners[key] = revoked;
    current();
    return () {
      _listeners.remove(key);
    };
  }

  void _checkLease(Object ticket, ActiveBundle bundle) {
    _check();
    _require(_owns(ticket, bundle));
    _check();
  }

  T _issue<T extends Object>(Object ticket, ActiveBundle bundle,
      Expando<bool> tickets, T Function(Object, ActiveBundle) factory,
      {bool wake = false}) {
    return _guard(() {
      _require(!wake || mobile != null);
      _require(tickets[ticket] != true);
      _checkLease(ticket, bundle);
      tickets[ticket] = true;
      final service = factory(ticket, bundle);
      try {
        _require(_claimed[service] != true);
        _claimed[service] = true;
        _checkLease(ticket, bundle);
        return service;
      } catch (_) {
        if (wake && service is WakeAuthority) _safe(service.retire);
        rethrow;
      }
    });
  }

  @override
  EventAuthority events(Object ticket, ActiveBundle bundle) =>
      _issue(ticket, bundle, _eventTickets, _events);

  @override
  WakeAuthority wake(Object ticket, ActiveBundle bundle) =>
      _issue(ticket, bundle, _wakeTickets, _wake, wake: true);

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    _notifying = true;
    final detach = _detach;
    _detach = null;
    final listeners = _listeners.values.toList();
    _listeners.clear();
    try {
      if (detach != null) _safe(detach);
      for (final revoked in listeners) {
        _safe(revoked);
      }
      _safe(_close);
    } finally {
      _notifying = false;
    }
  }
}

Future<void> launchDeployedChat(DeployedChat release,
    {required Duration limit}) async {
  try {
    if (release._launched || limit <= Duration.zero ||
        limit > const Duration(minutes: 1)) {
      throw StateError('Unavailable');
    }
    release._launched = true;
    if (!release.current()) throw StateError('Unavailable');
    await startSignedChat(release, limit: limit);
    if (!release.current()) throw StateError('Unavailable');
  } catch (_) {
    release.close();
    throw StateError('Unavailable');
  }
}
