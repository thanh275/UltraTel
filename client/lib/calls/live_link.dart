import 'installed_lease.dart';
import 'media.dart' show Lease;

typedef LegIdentity = ({String call, int seat});
typedef LinkProof = ({
  Lease lease,
  DateTime trustedNow,
  bool installed,
  bool connected,
  bool protected,
  bool revoked,
});
typedef CallDevices = ({
  Set<String> input,
  Set<String> output,
  Set<String> camera,
  bool canRecord,
  bool canFilm,
});
typedef TrackIntent = ({bool audio, bool camera, int height});

/// The paired media process verifies the signed lease and actual device
/// fence for every operation. It consumes each handle once across bindings.
/// Only the native fence may start direct/relay media. Native SFU installation
/// never dials. It buffers intent until SfuSession has attached that exact
/// encrypted room. Physically stop on expiry/revoke even if Dart stalls.
typedef LinkPrimitives = ({
  bool Function(Object) live,
  bool Function(Object) protectedMedia,
  void Function() Function(Object, void Function()) watch,
  bool Function(Object, LegIdentity) bind,
  LinkProof? Function(Object, Lease) observe,
  bool Function(Object, Lease) install,
  void Function(Object, Lease) cut,
  void Function(Object, LegIdentity?, bool) reset,
  CallDevices Function(Object) devices,
  bool Function(Object, String, String) select,
  bool Function(Object, Lease, TrackIntent) apply,
  void Function(Object) retire,
});

abstract class LiveLink implements LeaseDevice {
  LiveLink(this.ticket, this.origin, this._current, this.link);
  final Object ticket;
  final Uri origin;
  final bool Function() _current;
  final LinkPrimitives link;
  final _released = Expando<bool>();
  Lease? _pending, _installed;
  LegIdentity? _leg;
  bool _checking = false, _switching = false, _closed = false, _setting = false;
  int _turn = 0, _epoch = 0;
  DateTime? _clock;
  TrackIntent _intent = (audio: false, camera: false, height: 0);
  void Function()? _detach;

  Never denyCall() => throw StateError('Call capability unavailable');
  Lease? get installedLease => _installed;
  LegIdentity? get leg => _leg;
  int get legTurn => _turn;

  bool get live {
    if (_closed || _checking) return false;
    _checking = true;
    try {
      return _current() && !_closed && link.live(ticket) && !_closed;
    } catch (_) {
      return false;
    } finally {
      _checking = false;
    }
  }

  bool get protectedMedia => live && link.protectedMedia(ticket) && live;

  void activate() {
    if (_detach != null || _closed) denyCall();
    try {
      if (!live) denyCall();
      final stop = link.watch(ticket, close);
      if (_closed) {
        stop();
        denyCall();
      }
      _detach = stop;
      if (!live) denyCall();
    } catch (_) {
      close();
      denyCall();
    }
  }

  bool sameLeg(String call, int seat, int turn) =>
      !_switching &&
      _turn == turn &&
      _leg == (call: call, seat: seat) &&
      live &&
      !_switching &&
      _turn == turn;

  LinkProof? _sample(Lease lease) {
    final turn = _turn;
    bool valid() =>
        !_closed &&
        _released[lease] != true &&
        lease.epoch >= _epoch &&
        sameLeg(lease.call, lease.seat, turn);
    try {
      if (lease.handle.isEmpty ||
          lease.handle.length > 4096 ||
          // Seat identifies the participant. Epoch is the lease revision,
          // ordered only within this call and seat.
          lease.epoch <= 0 ||
          lease.epoch > 9007199254740991 ||
          !lease.until.isUtc ||
          !const {
            'direct',
            'relay',
            'sfu',
            'sfu-relay',
          }.contains(lease.route) ||
          !valid() ||
          !protectedMedia ||
          !valid())
        return null;
      final value = link.observe(ticket, lease);
      if (value == null ||
          !identical(value.lease, lease) ||
          value.revoked ||
          !value.protected ||
          !value.trustedNow.isUtc ||
          !value.trustedNow.isBefore(lease.until) ||
          _clock != null && value.trustedNow.isBefore(_clock!) ||
          !valid() ||
          identical(lease, _installed) && !value.installed)
        return null;
      _clock = value.trustedNow;
      return value;
    } catch (_) {
      return null;
    }
  }

  @override
  Duration remaining(Lease lease) {
    final proof = _sample(lease);
    return proof == null
        ? Duration.zero
        : lease.until.difference(proof.trustedNow);
  }

  bool authorizedLease(Lease lease) =>
      identical(_installed, lease) &&
      _sample(lease)?.installed == true &&
      identical(_installed, lease);
  @override
  bool connectedFor(Lease lease) =>
      identical(_installed, lease) &&
      _sample(lease)?.connected == true &&
      identical(_installed, lease);

  @override
  bool install(Lease lease) {
    if (_closed || _pending != null || _switching || _released[lease] == true)
      return false;
    if (identical(lease, _installed)) return authorizedLease(lease);
    if (_installed?.handle == lease.handle) return false;
    _pending = lease;
    var accepted = false;
    bool held() =>
        identical(lease, _pending) && !_closed && _released[lease] != true;
    try {
      if (remaining(lease) <= Duration.zero ||
          !held() ||
          !link.install(ticket, lease) ||
          !held() ||
          _sample(lease)?.installed != true ||
          !held())
        return false;
      _installed = lease;
      _epoch = lease.epoch;
      _intent = (audio: false, camera: false, height: 0);
      accepted = true;
      return true;
    } finally {
      if (identical(_pending, lease)) _pending = null;
      if (!accepted) release(lease);
    }
  }

  void retireMedia(Lease lease);
  void cancelLeg();
  void cancelRegistration();

  @override
  void release(Lease lease) {
    if (_released[lease] == true) return;
    _released[lease] = true;
    if (identical(_pending, lease)) _pending = null;
    if (identical(_installed, lease)) _installed = null;
    try {
      retireMedia(lease);
    } finally {
      link.cut(ticket, lease);
    }
  }

  bool _clearing = false;
  void _clear(bool retain) {
    ++_turn;
    if (_clearing) return;
    _clearing = true;
    final previous = _leg;
    final active = _installed, pending = _pending;
    _leg = null;
    if (!retain) _epoch = 0;
    _switching = true;
    final turn = _turn;
    try {
      try {
        cancelLeg();
      } finally {
        try {
          if (pending != null) release(pending);
        } finally {
          try {
            if (active != null) release(active);
          } finally {
            link.reset(ticket, previous, retain && !_closed && turn == _turn);
          }
        }
      }
      if (retain && !_closed && turn == _turn) _leg = previous;
      if (turn != _turn && retain && previous != null) {
        link.reset(ticket, previous, false);
      }
    } finally {
      _switching = false;
      _clearing = false;
    }
  }

  void bind(String call, int seat) {
    if (_switching ||
        call.trim().isEmpty ||
        seat < 1 ||
        seat > 9007199254740991 ||
        !live)
      denyCall();
    if (_leg != null) _clear(false);
    final next = (call: call, seat: seat);
    final turn = ++_turn;
    _switching = true;
    var done = false;
    try {
      if (!live || !link.bind(ticket, next) || turn != _turn || !live)
        denyCall();
      _leg = next;
      done = true;
    } finally {
      if (turn == _turn) _switching = false;
      if (!done) link.reset(ticket, next, false);
    }
  }

  void stop() {
    if (!_closed) _clear(false);
  }

  void suspend() {
    if (!_closed) _clear(true);
  }

  bool localAccess(String source) {
    if (!live) return false;
    final d = link.devices(ticket);
    return live &&
        switch (source) {
          'input' => d.canRecord,
          'camera' => d.canFilm,
          _ => false,
        };
  }

  Set<String> available(String category) {
    if (!live) return const {};
    final d = link.devices(ticket);
    final choices = Set<String>.unmodifiable(switch (category) {
      'input' => d.input,
      'output' => d.output,
      'camera' => d.camera,
      _ => const <String>{},
    });
    if (!live || choices.any((id) => id.trim().isEmpty)) return const {};
    return choices;
  }

  void select(String category, String id) {
    final turn = _turn;
    if (!available(category).contains(id) ||
        turn != _turn ||
        !link.select(ticket, category, id) ||
        !live ||
        turn != _turn)
      denyCall();
  }

  void _tracks({bool? mic, bool? video, int? height}) {
    final lease = _installed;
    final enabling = mic == true || video == true || height != null;
    if (lease == null) {
      if (enabling) denyCall();
      return;
    }
    if (_setting) {
      release(lease);
      denyCall();
    }
    _setting = true;
    try {
      final next = (
        audio: mic ?? _intent.audio,
        camera: video ?? _intent.camera,
        height: height ?? _intent.height,
      );
      if (!const {0, 180, 360, 720}.contains(next.height) ||
          next.audio && (!lease.mic || !localAccess('input')) ||
          next.camera && (!lease.camera || !localAccess('camera')) ||
          !authorizedLease(lease) ||
          !link.apply(ticket, lease, next) ||
          !authorizedLease(lease))
        denyCall();
      _intent = next;
    } catch (_) {
      release(lease);
      if (enabling) denyCall();
    } finally {
      _setting = false;
    }
  }

  void audio(bool on) => _tracks(mic: on);
  void camera(bool on) => _tracks(video: on);
  void limitHeight(int height) => _tracks(height: height);

  void close() {
    if (_closed) return;
    _closed = true;
    final detach = _detach;
    _detach = null;
    try {
      _clear(false);
    } finally {
      try {
        cancelRegistration();
      } finally {
        try {
          detach?.call();
        } finally {
          link.retire(ticket);
        }
      }
    }
  }
}
