import 'dart:async';

import '../features/pane.dart' show LocalAsset, Destination;
import '../messages/controller.dart' show ObservedAudioPort;
import 'controller.dart';
import 'live_objects.dart';
import 'live_picker.dart';
import 'live_upload.dart';
import 'sealed_upload.dart';

enum VoiceState { recording, paused, review }

enum VoiceAction { pause, resume, listen, seek, speed, earpiece, next }

typedef VoiceTarget = ({String room, int version, String operation});
typedef AudioCommand = ({
  VoiceAction action,
  Duration? position,
  double? speed,
  bool? enabled,
});

/// begin verifies the explicit microphone permission and active composer.
/// finish freezes a private selection and durably journals the exact target.
/// Native code must stop recording or playback on loss, prevent late starts,
/// and verify Sent against the signed publication before retiring the journal.
/// A null result is uncertain, never an instruction to retry or acknowledge.
typedef AudioPrimitives = ({
  VoiceTarget Function(Object, MediaWork) begin,
  bool Function(Object, MediaRead, Object?, AudioCommand) command,
  LocalAsset Function(Object, MediaWork, VoiceTarget) finish,
  void Function(Object, Object, VoiceTarget, Sent?) outcome,
  void Function(Object, Object?) discard,
  void Function(Object) retire,
});

// A Dart record may have a different identity on each read. This
// write-once owner binds the frozen target and the exact private work.
final class _VoiceAdmission {
  const _VoiceAdmission(this.destination, this.witness);
  final Destination destination;
  final MediaWork witness;
}

final class _Recording {
  _Recording(this.objects, this.work, this.onLoss);
  void Function()? onLoss;
  final LiveObjects objects;
  final MediaWork work;
  VoiceState state = VoiceState.recording;
  VoiceTarget? target;
  late final _VoiceAdmission admission;
  MediaController? sender;
  final stopped = Completer<void>();

  // Session listeners and the recording scope cannot wait for a stalled
  // transport to return. Only this recording owns this controller.
  void release() {
    if (!stopped.isCompleted) stopped.complete();
    final active = sender;
    sender = null;
    try {
      active?.dispose();
    } finally {
      objects.close();
    }
  }
}

final class LiveAudio implements ObservedAudioPort {
  LiveAudio(this._objects, this._picker, this._upload, this._native);
  final LiveObjects _objects;
  final PickerPrimitives _picker;
  final UploadPrimitives _upload;
  final AudioPrimitives _native;
  final _sending = Set<_Recording>.identity();
  _Recording? _active;
  MediaWork? _playback;
  bool _closed = false, _closing = false, _busy = false, _discarding = false;
  int _turn = 0;
  bool _notifying = false;
  // Voice may still present review controls until the user cancels.
  // A lost recording must never turn those calls into standalone playback.
  bool _lostRecording = false;
  bool get _blocked =>
      _closed ||
      _closing ||
      _busy ||
      _discarding ||
      _notifying ||
      _objects.dispatchBlocked;
  Object get _ticket => _objects.ticket;
  bool _owns(_Recording r) {
    if (!_sameRecording(r)) return false;
    final destination = r.admission.destination, watcher = r.admission.witness;
    return _sameRecording(r) &&
        watcher.current() &&
        _sameRecording(r) &&
        r.objects.targetCurrent(r.work.read.owner, destination) &&
        watcher.current() &&
        _sameRecording(r);
  }

  bool _sameRecording(_Recording r) =>
      !_closed &&
      identical(r, _active) &&
      r.work.current() &&
      identical(r, _active);

  // A recording's work transfers to the picker on finish, so its
  // cancellation subscription must have a distinct, private claim.
  void _lost(_Recording job) {
    if (identical(_active, job)) {
      _drop(interrupted: true);
    } else if (_sending.contains(job)) {
      job.release();
    }
  }

  // Keep the original player grant across seek, rate and route changes.
  // An observation from another operation can stop playback immediately.
  MediaRead _player(int turn) {
    final current = _playback;
    if (current != null) return current.read;
    final work = _objects.begin();
    if (_closed || turn != _turn) {
      _objects.abort(work);
      _objects.deny();
    }
    _playback = work;
    _objects.bindClaim(
      work,
      detached: (_) {
        if (identical(_playback?.handle, work.handle)) discard();
      },
    );
    return work.read;
  }

  @override
  void begin() => beginObserved(() {});

  @override
  void beginObserved(void Function() lost) {
    if (_blocked || _active != null) _objects.deny();
    if (_playback != null) discard();
    if (_blocked) _objects.deny();
    _busy = true;
    final turn = _turn;
    LiveObjects? child;
    try {
      child = _objects.recordingScope();
      final job = _Recording(child, child.begin(), lost);
      if (_closed || turn != _turn || !job.work.current() || turn != _turn)
        _objects.deny();
      _active = job;
      final target = _native.begin(_ticket, job.work);
      if (!_sameRecording(job) ||
          !mediaId(target.room) ||
          !mediaId(target.operation) ||
          _sending.any((old) => old.target?.operation == target.operation) ||
          target.version < 1 ||
          target.version > 9007199254740991)
        _objects.deny();
      // The recording work itself stays unclaimed until picker adoption.
      // A distinct witness retires this recording on a room policy change.
      final owner = job.work.read.owner;
      final live = _picker.target(_ticket, owner, target.room);
      if (live == null || !_sameRecording(job)) _objects.deny();
      final policy = child.snapshot(() => freezeTarget(live));
      if (policy.id != target.room ||
          policy.version != target.version ||
          !policy.kinds.contains('voice') ||
          !_sameRecording(job) ||
          !child.targetCurrent(owner, policy) ||
          !_sameRecording(job)) {
        _objects.deny();
      }
      final witness = child.begin(owner.session);
      if (!_sameRecording(job)) _objects.deny();
      child.bindClaim(witness, target: policy, detached: (_) => _lost(job));
      job.target = target;
      job.admission = _VoiceAdmission(policy, witness);
      if (!_owns(job)) _objects.deny();
      _lostRecording = false;
    } catch (_) {
      try {
        if (turn == _turn && _active != null) _drop(interrupted: true);
      } finally {
        child?.close();
      }
      _objects.deny();
    } finally {
      _busy = false;
    }
  }

  void _run(
    VoiceAction action, {
    Duration? position,
    double? rate,
    bool? enabled,
  }) {
    if (_blocked || _lostRecording) _objects.deny();
    _busy = true;
    final job = _active;
    final turn = _turn;
    var attempted = false;
    try {
      final state = job?.state;
      final permitted = switch (action) {
        VoiceAction.pause => state == VoiceState.recording,
        VoiceAction.resume =>
          state == VoiceState.paused || state == VoiceState.review,
        VoiceAction.listen => state == VoiceState.paused,
        VoiceAction.seek =>
          position != null &&
              !position.isNegative &&
              (state == null || state == VoiceState.review),
        VoiceAction.speed =>
          const [1.0, 1.5, 2.0].contains(rate) &&
              (state == null || state == VoiceState.review),
        VoiceAction.earpiece => state == null && enabled != null,
        VoiceAction.next => state == null,
      };
      if (!permitted) _objects.deny();
      attempted = true;
      final read = job?.work.read ?? _player(turn);
      final owner = job?.work ?? _playback;
      if (owner == null) _objects.deny();
      bool valid() =>
          !_closed &&
          turn == _turn &&
          read.current() &&
          (job == null
              ? _active == null && identical(_playback?.handle, owner.handle)
              : _owns(job)) &&
          turn == _turn;
      if (!valid() ||
          !_native.command(_ticket, read, owner.handle, (
            action: action,
            position: position,
            speed: rate,
            enabled: enabled,
          )) ||
          !valid())
        _objects.deny();
      if (job != null) {
        job.state = switch (action) {
          VoiceAction.pause => VoiceState.paused,
          VoiceAction.resume => VoiceState.recording,
          VoiceAction.listen => VoiceState.review,
          _ => job.state,
        };
      }
    } catch (_) {
      if (attempted && turn == _turn) _drop(interrupted: job != null);
      _objects.deny();
    } finally {
      _busy = false;
    }
  }

  @override
  void pause() => _run(VoiceAction.pause);
  @override
  void resume() => _run(VoiceAction.resume);
  @override
  void listen() => _run(VoiceAction.listen);
  @override
  void seek(Duration position) => _run(VoiceAction.seek, position: position);
  @override
  void speed(double rate) => _run(VoiceAction.speed, rate: rate);
  @override
  void earpiece(bool enabled) => _run(VoiceAction.earpiece, enabled: enabled);
  @override
  void next() => _run(VoiceAction.next);

  @override
  void finishAndSend() {
    final job = _active;
    final target = job?.target;
    if (job == null) _objects.deny();
    if (target == null || _blocked) {
      // Voice retires the local ID on *any* terminal handoff attempt.
      // Even an older outcome callback can enter here with a newer ID.
      if (identical(_active, job)) _drop(interrupted: true);
      _objects.deny();
    }
    _busy = true;
    try {
      if (!_owns(job)) _objects.deny();
      final file = _native.finish(_ticket, job.work, target);
      if (!_owns(job)) _objects.deny();
      final picker = LivePicker(job.objects, _picker);
      picker.acceptRecording(
        job.work,
        file,
        target.room,
        onLoss: () => _lost(job),
      );
      if (!_owns(job)) _objects.deny();
      // The recording and the picker must still authorize the same room
      // version. A second policy for that room cannot inherit the draft.
      final current = _picker.target(_ticket, job.work.read.owner, target.room);
      if (current == null || !_owns(job)) _objects.deny();
      final destination = job.objects.snapshot(() => freezeTarget(current));
      if (destination.id != target.room ||
          destination.version != target.version ||
          !destination.kinds.contains('voice') ||
          !_owns(job) ||
          !job.objects.ownsTogether({
            file.handle: job.work,
          }, target: destination) ||
          !_owns(job))
        _objects.deny();
      _active = null;
      job.onLoss = null;
      _sending.add(job);
      _submit(job, target, file, picker).ignore();
    } catch (_) {
      if (identical(job, _active)) _drop(interrupted: true);
      _objects.deny();
    } finally {
      _busy = false;
    }
  }

  Future<void> _submit(
    _Recording job,
    VoiceTarget target,
    LocalAsset file,
    LivePicker picker,
  ) async {
    Sent? confirmed;
    try {
      final session = job.work.read.owner.session;
      final device = LiveUpload(job.objects, picker, _upload);
      final sender = MediaController(session, SealedUpload(device));
      job.sender = sender;
      if (!job.work.current() || _closed) return;
      final selection = sender.prepare(file.handle, 'voice');
      if (selection == null ||
          _closed ||
          !job.work.current() ||
          !_sending.contains(job))
        return;
      final pending = sender.send(
        [selection],
        target.room,
        target.version,
        target.operation,
      );
      final waiting = Future.any<List<Sent>>([
        pending,
        job.stopped.future.then((_) => const <Sent>[]),
      ]);
      var kept = false;
      try {
        if (_closed || !job.work.current() || !_sending.contains(job)) return;
        kept = true;
      } finally {
        if (!kept) waiting.ignore();
      }
      final result = await waiting;
      if (_closed ||
          !job.work.current() ||
          !_sending.contains(job) ||
          result.length != 1)
        return;
      final reply = result.single;
      final admission = job.admission;
      final policy = admission.destination, witness = admission.witness;
      bool retained() =>
          !_closed &&
          !_closing &&
          _sending.contains(job) &&
          !job.stopped.isCompleted &&
          identical(job.sender, sender) &&
          identical(job.admission, admission) &&
          job.objects.pending(witness) &&
          job.objects.pending(job.work);
      if (reply.sequence > 0 &&
          reply.sequence <= 9007199254740991 &&
          mediaId(reply.receipt) &&
          mediaId(reply.reference) &&
          retained() &&
          witness.current() &&
          retained() &&
          job.work.current() &&
          retained() &&
          job.objects.ownsTogether({file.handle: job.work}, target: policy) &&
          retained()) {
        confirmed = reply;
      }
    } finally {
      final owned = _sending.remove(job);
      final previous = _notifying;
      _notifying = true;
      try {
        try {
          if (owned)
            _native.outcome(_ticket, job.work.handle, target, confirmed);
        } finally {
          job.release();
        }
      } finally {
        _notifying = previous;
      }
    }
  }

  @override
  void discard() => _drop(interrupted: false);

  void _drop({required bool interrupted}) {
    if (_discarding || _closed) return;
    _lostRecording = interrupted;
    _discarding = true;
    ++_turn;
    final job = _active, player = _playback;
    final notify = interrupted ? job?.onLoss : null;
    job?.onLoss = null;
    _active = null;
    _playback = null;
    try {
      try {
        final owned = job?.work ?? player;
        if (owned != null) _native.discard(_ticket, owned.handle);
      } finally {
        try {
          job?.release();
        } finally {
          if (player != null) _objects.abort(player);
        }
      }
    } catch (_) {
      if (!_closing) close();
      _objects.deny();
    } finally {
      // Even a failed native release must retire the matching Voice.
      // A subscriber cannot reenter and acquire the next owner here.
      try {
        notify?.call();
      } catch (_) {
        // The loss is terminal. Never notify again or undo the fence.
      } finally {
        _discarding = false;
      }
    }
  }

  void close() {
    if (_closed || _closing) return;
    _closing = true;
    try {
      _drop(interrupted: _active != null || _lostRecording);
    } finally {
      _closed = true;
      var failed = false;
      for (final job in _sending.toList(growable: false)) {
        _sending.remove(job);
        try {
          job.release();
        } catch (_) {
          failed = true;
        }
      }
      _native.retire(_ticket);
      if (failed) _objects.deny();
    }
  }
}
