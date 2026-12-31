import 'package:firebase_messaging/firebase_messaging.dart';

import '../access/controller.dart' show Stamp;
import '../identity/mobile_firebase.dart';

abstract interface class WakeChoice {
  Future<bool> chooseWake(Stamp stamp, bool allow);
}

/// Trusted per-ticket native authority only. Signed secure provisioning
/// conditionally registers the device and stores only opaque handles for
/// pendingTarget. Never persist or expose raw registrations or messages.
abstract interface class WakeAuthority {
  bool current();
  bool consented();

  /// Conditionally commit the device setting and encrypted pendingTarget
  /// atomically, including a disable on withdrawal. Recheck the exact ticket
  /// lease and current() through commit. Invalidate pending and active bindings
  /// on withdrawal and notify watch synchronously exactly when consent changes.
  Future<bool> setConsent(bool allow, bool Function() current);

  /// Atomically verify the exact FID is still registered and fresh for this
  /// live project and owner, with current ticket, explicit consent, OS
  /// authorization and APNs on Apple through commit. Reject superseded or
  /// invalidated work, including watch changes during provisioning.
  Future<void> bind(String fid);

  /// Atomically invalidate matching pending work and revoke only this owner's
  /// exact current FID binding. Never revoke a newer binding.
  void unregistered(String fid);

  /// Invalidate pending commits and conditionally revoke this exact owner's
  /// durable binding, even after restart. Never revoke a newer binding.
  void retire();

  /// Trigger a fresh authoritative pull only. A wake never grants access.
  void refresh();

  /// Signal external consent, ticket or permission changes synchronously.
  /// Never echo bind, unregistered or retire as new consent. Return a
  /// function that removes this watch.
  void Function() watch(void Function() changed);
}

final class MobileWake {
  MobileWake(MobileFirebase firebase, WakeAuthority authority)
      : _firebase = firebase,
        _authority = authority;

  final MobileFirebase _firebase;
  final WakeAuthority _authority;
  final List<void Function()> _stops = [];
  bool _started = false;
  bool _closed = false;
  bool _ready = false;
  bool _choosing = false;
  bool _running = false;
  bool _registration = false;
  bool _wake = false;
  bool _initiated = false;
  String? _pending;
  int _fidEpoch = 0;
  int _epoch = 0;

  bool get _apple => _firebase.platform == 'IP' || _firebase.platform == 'PA';

  bool get active => _ready && !_closed;

  /// Only an explicit user action may request notification authorization.
  Future<bool> choose(bool allow, bool Function() live) async {
    if (!active || _choosing) return false;
    _choosing = true;
    bool current() {
      try {
        return active && live() && active && _firebase.live && active &&
            _authority.current() && active && live() && active;
      } catch (_) {
        return false;
      }
    }

    try {
      if (!current()) return false;
      if (allow) {
        final settings = await _firebase.messaging.requestPermission(
          alert: true,
          badge: true,
          sound: true,
          provisional: false,
        );
        if (!current() ||
            settings.authorizationStatus != AuthorizationStatus.authorized) {
          return false;
        }
      }
      if (!current()) return false;
      final committed = await _authority.setConsent(allow, current);
      if (!current() || !committed) return false;
      final consent = _authority.consented();
      return current() && consent == allow;
    } catch (_) {
      return false;
    } finally {
      _choosing = false;
    }
  }

  void start() {
    if (_started || _closed) return;
    _started = true;
    if (_firebase.project != 'ultratel-app' ||
        (!_apple && _firebase.platform != 'AN' && _firebase.platform != 'TA')) {
      return;
    }
    try {
      _keep(_authority.watch(_changed));
      if (_closed) return;
      final registered = _firebase.messaging.onRegistered.listen(
        _registered,
        onError: (Object _) {},
      );
      _keep(() => registered.cancel().ignore());
      if (_closed) return;
      final unregistered = _firebase.messaging.onUnregistered.listen(
        _unregistered,
        onError: (Object _) {},
      );
      _keep(() => unregistered.cancel().ignore());
      if (_closed) return;
      final messages = FirebaseMessaging.onMessage.listen(
        _message,
        onError: (Object _) {},
      );
      _keep(() => messages.cancel().ignore());
      if (_closed) return;
      _ready = true;
      _changed();
    } catch (_) {
      close();
    }
  }

  void _keep(void Function() stop) {
    if (_closed) {
      _stop(stop);
    } else {
      _stops.add(stop);
    }
  }

  static void _stop(void Function() stop) {
    try {
      stop();
    } catch (_) {}
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _invalidate();
    _registration = false;
    _wake = false;
    for (final stop in _stops.reversed) {
      _stop(stop);
    }
    _stops.clear();
    _retire();
  }

  void _invalidate() {
    _epoch++;
    _fidEpoch++;
    _initiated = false;
    _pending = null;
  }

  void _retire() {
    try {
      _authority.retire();
    } catch (_) {}
  }

  bool _valid(int epoch) => !_closed && epoch == _epoch;

  bool _allowed(int epoch) {
    if (!_valid(epoch)) return false;
    try {
      if (_firebase.project == 'ultratel-app' &&
          _firebase.live &&
          _authority.current() &&
          _authority.consented() &&
          _valid(epoch)) {
        return true;
      }
    } catch (_) {}
    if (_valid(epoch)) _deny();
    return false;
  }

  void _deny() {
    _invalidate();
    _registration = false;
    _wake = false;
    _retire();
  }

  void _changed() {
    if (_closed) return;
    _invalidate();
    final epoch = _epoch;
    _wake = false;
    _registration = false;
    if (!_ready || !_allowed(epoch)) return;
    _registration = true;
    _schedule();
  }

  static bool _validFid(String fid) =>
      fid.isNotEmpty &&
      fid.length <= 4096 &&
      !fid.codeUnits.any((c) => c < 33 || c > 126 || c == 44);

  void _registered(String fid) {
    if (_closed || !_ready || !_initiated || !_validFid(fid)) return;
    if (!_allowed(_epoch)) return;
    _fidEpoch++;
    _pending = fid;
    _schedule();
  }

  void _unregistered(String fid) {
    if (_closed || !_validFid(fid)) return;
    if (_pending == fid) {
      _fidEpoch++;
      _pending = null;
    }
    try {
      _authority.unregistered(fid);
    } catch (_) {}
  }

  void _message(RemoteMessage message) {
    if (_closed || !_ready) return;
    try {
      final data = message.data;
      if (message.notification != null ||
          data.length != 1 ||
          data['ultratel'] is! String ||
          data['ultratel'] != 'wake' ||
          !_allowed(_epoch)) {
        return;
      }
      _wake = true;
      _schedule();
    } catch (_) {}
  }

  void _schedule() {
    if (_running || _closed) return;
    _running = true;
    Future<void>.microtask(_drain).ignore();
  }

  Future<void> _drain() async {
    try {
      while (!_closed && (_registration || _pending != null || _wake)) {
        final epoch = _epoch;
        final register = _registration;
        final binding = !register && _pending != null;
        final fidEpoch = _fidEpoch;
        if (register) {
          _registration = false;
        } else if (!binding) {
          _wake = false;
        }
        try {
          if (!await _authorized(epoch) || !_allowed(epoch)) continue;
          if (register || binding) {
            if (_apple) {
              final apns = await _firebase.messaging.getAPNSToken();
              if (!_allowed(epoch)) continue;
              if (apns == null || apns.isEmpty) {
                _deny();
                continue;
              }
              if (!await _authorized(epoch) || !_allowed(epoch)) continue;
            }
            if (register) {
              _initiated = true;
              try {
                await _firebase.messaging.register();
              } catch (_) {
                if (_valid(epoch)) {
                  _initiated = false;
                  _fidEpoch++;
                  _pending = null;
                }
                rethrow;
              }
            } else if (_initiated && fidEpoch == _fidEpoch) {
              final fid = _pending;
              _pending = null;
              if (fid != null) await _authority.bind(fid);
            }
            _allowed(epoch);
          } else {
            _authority.refresh();
          }
        } catch (_) {
          // Wait for a new external signal. Never retry automatically.
        } finally {
          if (binding && fidEpoch == _fidEpoch) _pending = null;
        }
      }
    } finally {
      _running = false;
    }
  }

  Future<bool> _authorized(int epoch) async {
    if (!_allowed(epoch)) return false;
    final settings = await _firebase.messaging.getNotificationSettings();
    if (!_allowed(epoch)) return false;
    if (settings.authorizationStatus != AuthorizationStatus.authorized) {
      _deny();
      return false;
    }
    return true;
  }
}
