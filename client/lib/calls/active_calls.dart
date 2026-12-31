import 'package:flutter/foundation.dart' show kIsWeb;

import '../chat_installation.dart' show EntryCalls;
import 'device_signaling.dart' show DeviceCallGrant;
import 'installed_lease.dart' show LeaseDevice;
import 'media.dart' show Lease;
import 'path_retry.dart' show PathMonitor;
import 'sfu_session.dart' show SfuAuthority, SfuSession;
import 'surface.dart' show NativeSurface;
import 'verified_events.dart' show CallEvent, CallEventSource;

/// Trusted, single-owner native authority. Every implementation must authenticate
/// the device, session, binding, exact lease, media permissions and revocation
/// atomically through each applicable observation, action and callback handoff.
/// Revocation permanently retires the authority. Cleanup remains available.
///
/// Native code must synchronously fence late callbacks and failed registrations,
/// including on cancellation, expiry, suspend, stop, revoke, lease release, bind
/// replacement and disposal. Disposers are synchronous and target only their
/// registration. Surface loss may occur during entry. Event offers are serialized
/// and begin only after registration returns, as required by CallEventSource.
/// Link waits must settle on cancellation and within the supplied timeout.
///
/// Trusted native SFU hardware must implement SfuAuthority and initialize the
/// SDK before provisioning keys. Install only the native fence and never dial
/// independently. Buffer authorized track intent without capture until verified
/// attachment. Watch and physically revoke media even during Dart stalls.
/// SFU link waits observe matching attachment or loss within the supplied bound.
/// The caller always rechecks connectedFor after waiting.
abstract interface class CallHardware
    implements LeaseDevice, NativeSurface, PathMonitor, CallEventSource {
  bool get live;

  /// Atomically authenticate and consume the exact mode, required HTTPS endpoint,
  /// encoded body and operation binding with the current leg lease or a fresh
  /// ring grant for the exact call and revision, even after local silence.
  /// Evidence must remain current through signing and transport handoff. Notify
  /// revocation synchronously, including during watch registration. Release is
  /// local and never restores a consumed binding.
  DeviceCallGrant? claim(String mode, Uri uri, String body, String operation);

  bool validRing(String id, int revision);
  void silence(String id);
  bool get protectedMedia;
  void bind(String call, int seat);
  void stop();
  void suspend();
  void retryWithin(Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  });
  Future<void> waitForLink(Lease lease, Duration limit);
  String nextOperation();
  void audio(bool on);
  void camera(bool on);
  void limitHeight(int height);
  bool localAccess(String source);
  Set<String> available(String category);
  void select(String category, String id);
  bool pictureInPicture(bool enabled, {Lease? lease, void Function()? onClosed});
}

/// Used only through BoundCallPort and its LegBinding. They own generation,
/// installed-lease and link revalidation. CallSurface owns surface tokens and
/// synchronous loss handling. PathRetry owns the retry budget, generation and
/// synchronous unregistration. BoundCallPort guards event registration, sequence
/// and liveness across acceptance. Native callbacks, disposers and link futures
/// pass through unchanged. DeviceSignaling owns signing, revocation and release
/// after a successful claim.
final class ActiveCalls extends EntryCalls {
  static final Expando<bool> _claimed = Expando<bool>();
  final CallHardware _hardware;
  late final SfuSession? _sfu;
  Lease? _pending;
  bool _installing = false;

  static bool _nativeSfu(Lease lease) => !kIsWeb &&
      (lease.route == 'sfu' || lease.route == 'sfu-relay');

  ActiveCalls(this._hardware) {
    if (_claimed[_hardware] == true) {
      throw StateError('Call hardware already claimed');
    }
    _claimed[_hardware] = true;
    _sfu = !kIsWeb && _hardware is SfuAuthority
        ? SfuSession(_hardware as SfuAuthority,
            (lease) => protectedMedia ? remaining(lease) : Duration.zero)
        : null;
  }

  CallHardware get _live {
    if (!_hardware.live) throw StateError('Call hardware unavailable');
    return _hardware;
  }

  @override
  DeviceCallGrant? claimCall(String mode, Uri uri, String body, String operation) {
    if ((mode != 'ring' && mode != 'leg') || operation.isEmpty || body.isEmpty ||
        uri.scheme != 'https' || uri.host.isEmpty || uri.port != 443 ||
        uri.userInfo.isNotEmpty || uri.authority.contains('@') ||
        uri.hasFragment || uri.hasQuery || !_hardware.live) {
      return null;
    }
    final grant = _hardware.claim(mode, uri, body, operation);
    if (grant == null) return null;
    var accepted = false;
    try {
      if (!_hardware.live || !grant.evidence.current() || !_hardware.live) {
        return null;
      }
      accepted = true;
      return grant;
    } finally {
      if (!accepted) grant.release();
    }
  }

  @override
  bool validRing(String id, int revision) =>
      _hardware.live && _hardware.validRing(id, revision);

  @override
  void silence(String id) => _hardware.silence(id);

  @override
  bool get protectedMedia => _hardware.live && _hardware.protectedMedia;

  @override
  bool connectedFor(Lease lease) {
    if (!_nativeSfu(lease)) {
      return _hardware.live && _hardware.connectedFor(lease);
    }
    final sfu = _sfu;
    return sfu != null && protectedMedia && sfu.connectedFor(lease) &&
        _hardware.connectedFor(lease) && protectedMedia &&
        sfu.connectedFor(lease);
  }

  void _reset(void Function() cleanup) {
    _pending = null;
    final installing = _installing;
    _installing = true;
    try {
      try {
        _sfu?.clear();
      } finally {
        cleanup();
      }
    } finally {
      _installing = installing;
    }
  }

  @override
  void bind(String call, int seat) => _reset(() => _live.bind(call, seat));

  @override
  void stop() => _reset(_hardware.stop);

  @override
  void suspend() => _reset(_hardware.suspend);

  @override
  void retryWithin(Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  }) => _live.retryWithin(limit,
      call: call, seat: seat, onPathReady: onPathReady);

  @override
  Future<void> waitForLink(Lease lease, Duration limit) =>
      _live.waitForLink(lease, limit);

  @override
  bool install(Lease lease) {
    if (_installing) return false;
    final nativeSfu = _nativeSfu(lease);
    final sfu = _sfu;
    if (nativeSfu && sfu == null) return false;
    _installing = true;
    _pending = lease;
    bool active() => identical(_pending, lease);
    var attempted = false;
    var installed = false;
    try {
      if (!_hardware.live || !active()) return false;
      if (nativeSfu && (!_hardware.protectedMedia || !active())) return false;
      attempted = true;
      if (!_hardware.install(lease)) return false;
      if (nativeSfu) {
        if (!active() || !protectedMedia || !active() ||
            !sfu!.install(lease) || !active()) {
          return false;
        }
      } else {
        sfu?.clear();
      }
      installed = active();
      return installed;
    } finally {
      _pending = null;
      try {
        if (nativeSfu && attempted && !installed) {
          try {
            sfu?.clear();
          } finally {
            _hardware.release(lease);
          }
        }
      } finally {
        _installing = false;
      }
    }
  }

  @override
  void release(Lease lease) {
    if (identical(_pending, lease)) _pending = null;
    try {
      _sfu?.release(lease);
    } finally {
      _hardware.release(lease);
    }
  }

  @override
  Duration remaining(Lease lease) =>
      _hardware.live ? _hardware.remaining(lease) : Duration.zero;

  @override
  String nextOperation() => _live.nextOperation();

  @override
  void audio(bool on) => (on ? _live : _hardware).audio(on);

  @override
  void camera(bool on) => (on ? _live : _hardware).camera(on);

  @override
  void limitHeight(int height) => _live.limitHeight(height);

  @override
  bool localAccess(String source) =>
      _hardware.live && _hardware.localAccess(source);

  @override
  Set<String> available(String category) =>
      _hardware.live ? _hardware.available(category) : const <String>{};

  @override
  void select(String category, String id) => _live.select(category, id);

  @override
  bool pictureInPicture(bool enabled, {Lease? lease, void Function()? onClosed}) =>
      (!enabled || _hardware.live) &&
      _hardware.pictureInPicture(enabled, lease: lease, onClosed: onClosed);

  @override
  bool enter(Lease lease, Object token, void Function() onLost) =>
      _hardware.live && _hardware.enter(lease, token, onLost);

  @override
  bool isOpen(Lease lease, Object token) =>
      _hardware.live && _hardware.isOpen(lease, token);

  @override
  bool exit(Lease lease, Object token) => _hardware.exit(lease, token);

  @override
  bool haltCamera(Lease lease, Object token) =>
      _hardware.haltCamera(lease, token);

  @override
  void Function() watch(
    String call,
    int seat,
    Duration limit,
    void Function() onReady,
  ) => _live.watch(call, seat, limit, onReady);

  @override
  void Function() watchCallEvents(Future<bool> Function(CallEvent) accept) =>
      _live.watchCallEvents(accept);
}
