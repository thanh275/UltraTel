import 'dart:typed_data';

import '../access/controller.dart';
import '../contacts/controller.dart';
import '../media/controller.dart';
import '../media/viewer.dart';
import '../messages/controller.dart' show AudioPort;
import '../restart/controller.dart';
import '../sync/cursor.dart';
import 'coordinator.dart';
import 'session.dart';

import '../calls/controller.dart';
import '../calls/media.dart';
import '../calls/verified_events.dart';
import '../rooms/controller.dart';
import 'm3.dart';

// @K1h K1d K1g H4c
// Insert under the existing RestartController and SessionGuard. No second PIN state.
final class CallGuard implements GuardPort {
  final GuardPort base;
  late final CallsController calls;
  CallGuard(this.base);
  @override
  void stopCall() {
    try {
      calls.revoke();
    } finally {
      base.stopCall();
    }
  }

  @override
  void reconnectCallFor(Duration limit) {
    calls.reconnectCallFor(limit);
  }

  @override
  bool mayRead(Stamp s) => base.mayRead(s);
  @override
  bool mayRing() => base.mayRing();
  @override
  bool mayType({required bool offline}) => base.mayType(offline: offline);
  @override
  bool currentControl(int revision, Gate next) =>
      base.currentControl(revision, next);
  @override
  bool get restartPending => base.restartPending;
  @override
  Future<Reply> verify(Uint8List digits, {required bool offline}) =>
      base.verify(digits, offline: offline);
  @override
  Future<Stamp?> takeRegistration(String flow) => base.takeRegistration(flow);
  @override
  Future<void> preserveRestart(String ref) => base.preserveRestart(ref);
  @override
  Future<Stamp?> reconcileRestart() => base.reconcileRestart();
  @override
  void cover() => base.cover();
  @override
  void invalidateReads() => base.invalidateReads();
  @override
  void discardContent() => base.discardContent();
}

// @K1a K1b K1g K1h K2a K2b
final class M4Client {
  late final M3Client base;
  late final CallsController calls;
  late final RoomsController rooms;
  void Function()? _releaseEvents;
  bool _disposed = false, _eventsLive = false, _receiving = false;
  M4Client(
    GuardPort guard,
    RestartVault vault,
    RestartTransport commands,
    ChatTransport transport,
    Surfaces ui,
    Visibility rights,
    AudioPort audio,
    AddressBook book,
    void Function(String?, bool) warning,
    MediaPort encoder,
    MemoryViewer player,
    CallPort rtc,
  ) {
    final wrapped = CallGuard(guard);
    base = M3Client(
      wrapped,
      vault,
      commands,
      transport,
      ui,
      rights,
      audio,
      book,
      warning,
      encoder,
      player,
    );
    calls = CallsController(base.chat.session, base.chat.alerts, rtc);
    wrapped.calls = calls;
    rooms = RoomsController(calls);
    if (rtc is CallEventSource) {
      try {
        _releaseEvents = (rtc as CallEventSource).watchCallEvents(_receive);
        _eventsLive = true;
      } catch (_) {
        dispose();
        rethrow;
      }
    }
  }

  Future<bool> _receive(CallEvent event) async {
    if (!_eventsLive || _disposed || _receiving) return false;
    _receiving = true;
    try {
      const max = 9007199254740991;
      bool positive(int value) => value > 0 && value <= max;
      bool validId(String value) => value.isNotEmpty &&
          value == value.trim() && value.runes.length <= 192 &&
          !value.runes.any((r) => r < 32 || (r >= 127 && r <= 159));
      final id = event.call, kind = event.kind;
      if (!positive(event.sequence) || !positive(event.revision) ||
          !validId(id)) return false;
      final ringing = kind == 'call.ringing';
      final revoked = kind == 'rtc.revoked';
      final removal = kind == 'room.removed';
      final ownSeat = revoked || removal || kind == 'room.requestMic';
      final hint = const {'room.tracks', 'rtc.authorized', 'rtc.quality'}
          .contains(kind);
      if (!ringing && !ownSeat && !hint && !const {
        'call.answered', 'call.silenced', 'call.ended', 'call.history',
        'call.historyRemoved', 'room.invited', 'room.changed', 'room.joined',
        'call.updated', 'call.videoRequested', 'call.reconnecting',
      }.contains(kind)) return false;
      if (ringing) {
        if (!validId(event.caller) ||
            !const {'audio', 'video'}.contains(event.mode)) return false;
      } else if (event.caller.isNotEmpty || event.mode.isNotEmpty || event.group) {
        return false;
      }
      if (ownSeat ? !positive(event.seat) : event.seat != 0) return false;
      if (revoked
          ? event.revokedThrough < event.seat || event.revokedThrough >= max
          : event.revokedThrough != 0) return false;

      final session = base.chat.session;
      final epoch = session.epoch;
      final needsRead = !ringing && !revoked && !removal &&
          kind != 'call.silenced' && kind != 'call.ended';
      final readTurn = needsRead ? session.gate.bindReadTurn() : null;
      bool owns() => !_disposed && _eventsLive && session.epoch == epoch &&
          (!ownSeat || calls.ownsEventSeat(id, event.seat)) &&
          (readTurn == null || readTurn());
      bool current() => owns() && event.current() && owns();
      var stale = false;
      bool fresh() {
        if (stale) return false;
        try {
          if (current() && (!needsRead || (session.open && current()))) {
            return true;
          }
        } catch (_) {
          stale = true;
          return false;
        }
        stale = true;
        return false;
      }

      if (!fresh()) return false;
      if (ringing && (!session.gate.canRing || !fresh() ||
          !calls.port.validRing(id, event.revision) || !fresh() ||
          !session.gate.canRing || !fresh())) return false;
      if (!event.consume() || !fresh()) return false;
      if (ringing) {
        return ring(Incoming(id, event.caller, event.mode, event.revision,
            group: event.group)) && fresh();
      }
      if (revoked || removal) {
        final open = session.open;
        if (!fresh()) return false;
        if (revoked && open) {
          calls.recheckMedia(id, event.revokedThrough + 1);
        } else {
          calls.stopIf(id);
        }
        return !_disposed && session.epoch == epoch;
      }
      if (!fresh()) return false;
      await notice(hint ? 'call.updated' : kind, id,
          revision: event.revision, forOwnSeat: ownSeat, freshness: fresh);
      return fresh();
    } catch (_) {
      return false;
    } finally {
      _receiving = false;
    }
  }
  // @K1h K1a K1b K1d H4c
  void offline() {
    base.chat.access.interrupt(Signal.networkLost);
  }

  void security(Signal reason) {
    base.chat.access.interrupt(reason);
    if (reason == Signal.credentialsChanged) calls.revoke();
  }

  Future<void> foreground({required bool online}) async {
    await base.foreground(online: online);
    calls.lifecycle(hidden: false, locked: false);
  }

  Future<void> digit(int n) async {
    await base.digit(n);
    calls.pruneRings();
    if (base.chat.session.open) calls.lifecycle(hidden: false, locked: false);
  }

  // Consume only authenticated device-scoped notices on a monotonic cursor, never a raw notification.
  bool ring(Incoming event) => calls.incoming(event);
  // @K1f K1g K1h K2a K2b H4c
  Future<void> notice(
    String kind,
    String id, {
    required int revision,
    bool forOwnSeat = false,
    bool Function()? freshness,
  }) async {
    bool fresh() {
      try {
        return freshness?.call() ?? true;
      } catch (_) {
        return false;
      }
    }
    bool readable() {
      if (!fresh()) return false;
      final open = base.chat.session.open;
      return fresh() && open;
    }
    if (!fresh()) return;
    switch (kind) {
      case 'call.answered':
        calls.silence(id);
        if (!fresh()) return;
        await calls.prepare(id);
        if (!fresh() || !readable()) return;
        await calls.refresh(id);
        if (!fresh()) return;
        return;
      case 'call.silenced':
        calls.silence(id);
        if (!fresh()) return;
        return;
      case 'call.ended':
        rooms.forget(id);
        if (!fresh()) return;
        calls.silence(id);
        if (!fresh()) return;
        calls.stopIf(id);
        if (!fresh()) return;
        return;
      case 'room.removed':
        rooms.forget(id);
        if (!fresh()) return;
        if (forOwnSeat) calls.stopIf(id);
        if (!fresh()) return;
        break;
      case 'rtc.revoked':
        if (forOwnSeat) calls.recheckMedia(id, revision);
        if (!fresh()) return;
        break;
      case 'call.history':
      case 'call.historyRemoved':
        calls.log.clear();
        if (!fresh()) return;
        base.chat.invalidate();
        if (!fresh()) return;
        if (readable()) {
          await calls.log.load();
          if (!fresh()) return;
          await base.chat.start();
          if (!fresh()) return;
        }
        return;
      case 'room.requestMic':
        if (!forOwnSeat || revision <= 0) return;
        final session = base.chat.session;
        final epoch = session.epoch;
        if (!fresh()) return;
        final readTurn = session.gate.bindReadTurn();
        if (!fresh()) return;
        final x = calls.current;
        if (!fresh() || x == null || x.call != id || id.isEmpty || id.runes.length > 192 ||
            !x.group || x.room.isEmpty || x.room.runes.length > 192 ||
            x.seat <= 0 || x.revision <= 0 || revision < x.revision ||
            !const {'audio', 'video'}.contains(x.mode) ||
            !const {'connecting', 'active', 'reconnecting'}.contains(x.phase)) {
          return;
        }
        bool valid() => fresh() && readTurn() && readable() && readTurn() &&
            session.epoch == epoch && fresh();
        if (!valid()) return;
        final same = identical(calls.current, x);
        if (!fresh() || !same) return;
        if (revision > x.revision) {
          try {
            if (!valid()) return;
            final refreshed = await calls.refresh(id);
            if (!fresh() || !refreshed) return;
          } catch (_) {
            return;
          }
        }
        if (!valid()) return;
        final live = calls.current;
        if (!fresh() || live == null || live.call != id || !live.group ||
            live.revision != revision || live.room != x.room ||
            live.seat != x.seat ||
            !const {'audio', 'video'}.contains(live.mode) ||
            !const {'connecting', 'active', 'reconnecting'}.contains(live.phase)) {
          return;
        }
        if (!valid()) return;
        rooms.requestMic(id);
        if (!fresh()) return;
        return;
      case 'room.invited':
        if (!readable()) return;
        await rooms.discover(id);
        if (!fresh()) return;
        return;
      case 'room.changed':
      case 'room.joined':
      case 'call.updated':
      case 'call.videoRequested':
      case 'call.reconnecting':
        break;
      default:
        return;
    }
    if (!readable() || !fresh()) return;
    await calls.refresh(id);
    if (!fresh()) return;
  }

  Future<bool> change(Change event) async {
    switch (event.kind) {
      case 'generation.changed':
      case 'device.revoked':
      case 'group.changed':
      case 'group.policy':
      case 'conversation.cleared':
      case 'peer.restarted':
      case 'privacy.changed':
      case 'retention.changed':
      case 'policy.changed':
        calls.log.clear();
        rooms.clear();
        break;
    }
    return base.change(event);
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _eventsLive = false;
    final release = _releaseEvents;
    _releaseEvents = null;
    try {
      release?.call();
    } finally {
      try {
        rooms.dispose();
      } finally {
        try {
          calls.dispose();
        } finally {
          base.dispose();
        }
      }
    }
  }
}
