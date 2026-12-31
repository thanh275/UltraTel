import 'dart:async';

import 'package:livekit_client/livekit_client.dart' as lk;

import 'media.dart' show Lease;
import 'sfu_config.dart';

final class SfuRoom {
  final SfuConfig config;
  final void Function() _onLost;

  SfuRoom(this.config, this._onLost);

  static final _jwt = RegExp(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$');
  final _result = Completer<bool>();
  lk.Room? _room;
  Future<void> Function()? _disposeListener;
  Timer? _timer;
  bool _started = false;
  bool _terminal = false;
  bool _joined = false;

  bool get connected {
    final room = _room;
    return !_terminal && _joined && room != null && _validRoom(room);
  }

  lk.Room? get verified => connected ? _room : null;

  bool _validRoom(lk.Room room) {
    try {
      final manager = room.e2eeManager;
      return room.name == config.room &&
          room.localParticipant?.identity == config.participant &&
          !room.isRecording &&
          room.connectionState == lk.ConnectionState.connected &&
          manager != null &&
          manager.isDataChannelEncryptionEnabled &&
          identical(manager.keyProvider, config.keys);
    } catch (_) {
      return false;
    }
  }

  void _resolve(bool success) {
    _timer?.cancel();
    _timer = null;
    if (!_result.isCompleted) _result.complete(success);
  }

  static Future<void> _tearDown(lk.Room room) async {
    try {
      await room.disconnect();
    } catch (_) {}
    try {
      await room.dispose();
    } catch (_) {}
  }

  void _finish(bool lost) {
    if (_terminal) return;
    _terminal = true;
    _resolve(false);
    final disposeListener = _disposeListener;
    final room = _room;
    _disposeListener = null;
    _room = null;
    if (lost) {
      try {
        _onLost();
      } catch (_) {}
    }
    if (disposeListener != null) {
      unawaited(Future<void>.microtask(disposeListener).catchError((Object _) {}));
    }
    if (room != null) {
      unawaited(Future<void>.microtask(() => _tearDown(room)));
    }
  }

  void _lose() => _finish(true);

  void close() => _finish(false);

  void _checkTrack(lk.TrackPublication publication) {
    if (publication.encryptionType != lk.EncryptionType.kGcm ||
        (publication.source != lk.TrackSource.camera &&
            publication.source != lk.TrackSource.microphone)) {
      _lose();
    }
  }

  void _listen(lk.Room room) {
    final listener = room.createListener();
    _disposeListener = () async {
      await listener.dispose();
    };
    listener
      ..on<lk.RoomDisconnectedEvent>((_) => _lose())
      ..on<lk.RoomResumingEvent>((_) => _lose())
      ..on<lk.RoomReconnectingEvent>((_) => _lose())
      ..on<lk.RoomRecordingStatusChanged>((event) {
        if (event.activeRecording) _lose();
      })
      ..on<lk.TrackE2EEStateEvent>((event) {
        if (event.state != lk.E2EEState.kNew &&
            event.state != lk.E2EEState.kOk &&
            event.state != lk.E2EEState.kKeyRatcheted) {
          _lose();
        }
      })
      ..on<lk.LocalTrackPublishedEvent>((event) => _checkTrack(event.publication))
      ..on<lk.TrackSubscribedEvent>((event) => _checkTrack(event.publication));
  }

  Future<bool> join(
    Lease lease,
    Duration limit,
    bool Function() current,
    String? Function() takeTicket,
  ) {
    if (_started || _terminal) return Future<bool>.value(false);
    _started = true;
    final watch = Stopwatch()..start();
    if (limit <= Duration.zero || limit > const Duration(seconds: 20)) {
      close();
      return _result.future;
    }
    _timer = Timer(limit, close);

    bool fresh() => !_terminal && watch.elapsed < limit && current() &&
        !_terminal && watch.elapsed < limit;

    Future<void> connect() async {
      try {
        if (!fresh() || !config.accepts(lease) || !fresh()) return;
        final options = config.options(lease);
        if (!fresh()) return;
        final room = config.createRoom(lease);
        if (_terminal) {
          unawaited(_tearDown(room));
          return;
        }
        _room = room;
        if (!fresh()) return;
        _listen(room);
        if (!fresh()) return;
        final ticket = takeTicket();
        if (ticket == null || ticket.length > 8192 ||
            !_jwt.hasMatch(ticket) || !fresh()) return;
        try {
          await room.connect(
            config.endpoint,
            ticket,
            connectOptions: options,
            fastConnectOptions: lk.FastConnectOptions(),
          );
        } finally {
          if (_terminal) unawaited(_tearDown(room));
        }
        if (!fresh() || !_validRoom(room) || !fresh()) return;
        _joined = true;
        _resolve(true);
      } catch (_) {
        // SDK and issuer errors must remain private.
      } finally {
        if (!_joined) close();
      }
    }

    unawaited(connect());
    return _result.future;
  }
}
