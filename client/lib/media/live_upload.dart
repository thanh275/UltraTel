import 'dart:async';

import '../features/pane.dart' show Destination;
import 'controller.dart';
import 'live_objects.dart';
import 'live_picker.dart';
import 'part_sequence.dart';
import 'sealed_upload.dart';
import 'selection_proof.dart';

typedef EncodingResult = ({
  Prepared item,
  int sourceHeight,
  int height,
  bool private,
  bool verified,
  bool original,
  bool applied,
  String room,
  String operation,
});
typedef PartReceipt = ({
  Object handle,
  Permit permit,
  String object,
  int offset,
  int bytes,
  bool verified,
});

/// The host encrypts locally, stores no unprotected original and authorizes
/// every destination and source reference through commit. put authenticates
/// the storage permit, assigned range, ciphertext and storage receipt.
/// inventory receives a fresh child work handle for the manifest, linked to
/// the original Prepared envelope. Verify its parent and ordered receipts
/// before issuing a manifest owned by this child, never by a second parent.
/// Cancellation keeps uncertain writes in the protected operation journal.
typedef UploadPrimitives = ({
  Future<EncodingResult> Function(Object, MediaWork, Selection, String, String)
  encode,
  bool Function(Object, MediaWork, Prepared, String, String, String?) permits,
  Future<PartReceipt> Function(Object, MediaWork, Prepared, Permit, int, int)
  put,
  Future<String> Function(Object, MediaWork, Prepared, List<Object>) inventory,
});

final class _Transfer {
  final _lost = Completer<void>();
  MediaWork? work;
  bool get retired => _lost.isCompleted;
  void cut() {
    if (!_lost.isCompleted) _lost.complete();
  }

  Future<T> wait<T>(Future<T> result, bool Function() active) {
    final pending = Future.any<T>([
      result,
      _lost.future.then<T>((_) => throw StateError('Retired transfer')),
    ]);
    var kept = false;
    try {
      if (_lost.isCompleted || !active() || _lost.isCompleted)
        throw StateError('Invalid transfer');
      kept = true;
      return pending;
    } finally {
      if (!kept) {
        cut();
        pending.ignore();
      }
    }
  }
}

final class _Upload {
  _Upload(this.work, this.item, this.room, this.operation, this.source);
  final MediaWork work;
  final Prepared item;
  final String room, operation;
  final String? source;
  final parts = <Object>[];
  final unique = Set<Object>.identity();
  int offset = 0;
  bool adopted = false, finalized = false;
  _Transfer? pending;
  String? manifest;
  MediaWork? inventory;
  bool get retiredChild => manifest != null && inventory == null;
  void retireChild(MediaWork task) {
    if (identical(inventory?.handle, task.handle)) inventory = null;
  }
}

final class LiveUpload implements UploadDevice {
  LiveUpload(this.objects, this.picker, this._native);
  final LiveObjects objects;
  final LivePicker picker;
  final UploadPrimitives _native;
  final _uploads = <String, _Upload>{};
  final _permits = Expando<bool>();
  final _encoding = <String, _Transfer>{};
  bool _closed = false, _cancelling = false, _calling = false;
  int _turn = 0;

  // Library rebind snapshots its arguments before forward can register
  // work. A cancel inside that snapshot must also fence this admission.
  bool Function() bindTurn() {
    if (_blocked) objects.deny();
    final turn = _turn;
    return () => !_closed && !_cancelling && turn == _turn;
  }

  Object get _ticket => objects.ticket;
  bool get _blocked =>
      _closed || _cancelling || _calling || objects.dispatchBlocked;

  T _call<T>(T Function() body) {
    if (_blocked) objects.deny();
    _calling = true;
    try {
      return body();
    } finally {
      _calling = false;
    }
  }

  @override
  Future<String> capture({required bool video}) =>
      _call(() => picker.capture(video));

  bool _held(_Upload slot) =>
      !_closed && !_cancelling && identical(_uploads[slot.item.envelope], slot);
  bool _owns(_Upload slot) {
    final id = slot.manifest, manifest = slot.inventory;
    return _held(slot) &&
        slot.adopted &&
        (id == null
            ? objects.owns(slot.item.envelope, slot.work)
            : manifest != null && objects.owns(id, manifest)) &&
        _held(slot);
  }

  bool _current(_Upload slot) {
    var retained = false;
    try {
      return retained =
          _owns(slot) &&
          _native.permits(
            _ticket,
            slot.work,
            slot.item,
            slot.room,
            slot.operation,
            slot.source,
          ) &&
          _owns(slot);
    } finally {
      // A retired child invalidates publication. Only the owner of the
      // parent envelope can release it (or a genuine parent loss).
      if (!retained && !slot.retiredChild) {
        _drop(slot);
      }
    }
  }

  @override
  bool current(Prepared item, String room, String operation, {String? source}) {
    final slot = _uploads[item.envelope];
    return !_blocked &&
        slot != null &&
        identical(slot.item, item) &&
        slot.room == room &&
        slot.operation == operation &&
        slot.source == source &&
        _call(() => _current(slot));
  }

  _Transfer _reserve(String room, String operation) {
    if (_blocked ||
        !mediaId(room) ||
        !mediaId(operation) ||
        _encoding.containsKey(operation) ||
        _uploads.values.any((s) => s.operation == operation))
      objects.deny();
    return _encoding[operation] = _Transfer();
  }

  bool _reserved(String operation, _Transfer wait) =>
      !_closed && !_cancelling && identical(_encoding[operation], wait);

  void _bind(
    MediaWork task,
    String operation,
    _Transfer wait, {
    Destination? target,
    Selection? selection,
    required String room,
  }) {
    if (!_reserved(operation, wait) || wait.work != null) objects.deny();
    void detached(String? name) {
      wait.cut();
      if (_reserved(operation, wait)) _encoding.remove(operation);
      final slot = _uploads[name];
      if (slot != null && identical(slot.work.handle, task.handle)) {
        _uploads.remove(name);
        slot.pending?.cut();
      }
    }

    if (selection != null) {
      picker.bindEncoding(task, selection, room, detached);
    } else {
      if (target == null || target.id != room) objects.deny();
      objects.bindClaim(task, target: target, detached: detached);
    }
    // Ownership starts after successful binding. An alias rejected by the
    // object registry may belong to an unrelated ongoing upload.
    wait.work = task;
    if (!_reserved(operation, wait) ||
        !task.current() ||
        !_reserved(operation, wait))
      objects.deny();
  }

  void _keep(
    MediaWork task,
    Prepared item,
    String room,
    String operation,
    String? source,
    _Transfer wait,
  ) {
    if (!_reserved(operation, wait) ||
        !mediaId(item.object) ||
        !mediaId(item.envelope) ||
        item.object == item.envelope ||
        item.bytes < 1 ||
        item.bytes > 2000000000 ||
        source != null && (!mediaId(source) || source == item.envelope) ||
        _uploads.containsKey(item.envelope) ||
        !task.current() ||
        !_reserved(operation, wait))
      objects.deny();
    final slot = _Upload(task, item, room, operation, source);
    // A synchronous release during adopt must see this exact provisional
    // allocation, but it must not be eligible to sign, put or publish.
    _uploads[item.envelope] = slot;
    try {
      objects.adopt(task, [item.envelope]);
      if (!_held(slot) || !_reserved(operation, wait)) objects.deny();
      slot.adopted = true;
      if (!_current(slot)) objects.deny();
    } catch (_) {
      _drop(slot);
      rethrow;
    }
  }

  // Acquire the operation before any destination callback and hold the
  // source and full signed destination policy through adoption.
  Future<Prepared?> forward(
    MediaWork task,
    Destination to,
    String operation,
    String source,
    Future<Prepared?> Function() request,
  ) async {
    final wait = _reserve(to.id, operation);
    var kept = false;
    try {
      final result = _call(() {
        if (!mediaId(source)) objects.deny();
        _bind(task, operation, wait, room: to.id, target: to);
        if (!task.current() || !_reserved(operation, wait)) objects.deny();
        return wait.wait(
          request(),
          () => _reserved(operation, wait) && task.current(),
        );
      });
      final item = await result;
      if (item == null) return null;
      _call(() => _keep(task, item, to.id, operation, source, wait));
      kept = true;
      return item;
    } finally {
      if (identical(_encoding[operation], wait)) _encoding.remove(operation);
      final acquired = wait.work;
      if (!kept && acquired != null && identical(acquired.handle, task.handle))
        objects.abort(acquired);
    }
  }

  @override
  Future<EncodingProof> encode(
    Selection input,
    String room,
    String operation,
  ) async {
    final wait = _reserve(room, operation);
    MediaWork? allocated;
    var kept = false;
    try {
      final start = _call(() {
        final frozen = objects.snapshot(() => freezeSelection(input));
        if (frozen.height != input.height ||
            !_reserved(operation, wait) ||
            !picker.allows(frozen, room) ||
            !_reserved(operation, wait))
          objects.deny();
        final task = objects.begin();
        allocated = task;
        _bind(task, operation, wait, room: room, selection: frozen);
        if (!task.current() ||
            !_reserved(operation, wait) ||
            !picker.allows(frozen, room) ||
            !_reserved(operation, wait))
          objects.deny();
        return (
          frozen: frozen,
          result: wait.wait(
            _native.encode(_ticket, task, frozen, room, operation),
            () =>
                _reserved(operation, wait) &&
                task.current() &&
                picker.allows(frozen, room) &&
                task.current(),
          ),
        );
      });
      final result = await start.result;
      final task = allocated!, frozen = start.frozen;
      return _call<EncodingProof>(() {
        if (!_reserved(operation, wait) ||
            !task.current() ||
            result.room != room ||
            result.operation != operation)
          objects.deny();
        final proof = EncodingProof(
          input,
          result.item,
          result.sourceHeight,
          result.height,
          result.private,
          result.verified,
          result.original,
          result.applied,
        );
        objects.snapshot(() {
          if (!matchesEncoding(proof, input) ||
              result.item.chunk > 9007199254740991 ||
              input.edits.length != frozen.edits.length)
            objects.deny();
          for (var i = 0; i < frozen.edits.length; i++) {
            if (!identical(frozen.edits[i], input.edits[i])) objects.deny();
          }
        });
        if (!_reserved(operation, wait) || !picker.allows(frozen, room))
          objects.deny();
        _keep(task, result.item, room, operation, null, wait);
        kept = true;
        return proof;
      });
    } finally {
      if (identical(_encoding[operation], wait)) _encoding.remove(operation);
      if (!kept && allocated != null) objects.abort(allocated!);
    }
  }

  _Upload _claim(Prepared item) {
    final slot = _uploads[item.envelope];
    if (_blocked ||
        slot == null ||
        !slot.adopted ||
        !identical(item, slot.item) ||
        slot.pending != null ||
        slot.source != null ||
        slot.finalized)
      objects.deny();
    slot.pending = _Transfer();
    return slot;
  }

  void _drop(_Upload slot) {
    if (!identical(_uploads[slot.item.envelope], slot)) return;
    _uploads.remove(slot.item.envelope);
    slot.pending?.cut();
    objects.abort(slot.work);
  }

  @override
  Future<PartProof> put(
    Prepared item,
    Permit permit,
    int offset,
    int bytes,
  ) async {
    final slot = _claim(item), wait = slot.pending!;
    var accepted = false;
    MediaDeadline? watch;
    final elapsed = Stopwatch();
    Duration remaining = Duration.zero;
    try {
      final end = DateTime.tryParse(permit.deadline);
      final rest = item.cipherBytes - offset;
      final pending = _call(() {
        if (slot.offset != offset ||
            bytes <= 0 ||
            bytes != (rest < item.chunk ? rest : item.chunk) ||
            !mediaId(permit.permit) ||
            end == null ||
            !end.isUtc ||
            !end.isAfter(objects.read().owner.utc) ||
            _permits[permit] == true ||
            !_current(slot))
          objects.deny();
        // Arm before dispatch. Time spent in the provider counts, even
        // when it never resolves its future. A lost acknowledgement stays
        // uncertain and must not publish a part or open a retry.
        elapsed.start();
        // Use the latest completed observation, including any later
        // sample taken by the final ownership probes or a sibling scope.
        remaining = objects.remainingUntil(end);
        if (remaining <= elapsed.elapsed ||
            !_held(slot) ||
            !identical(slot.pending, wait))
          objects.deny();
        final lease = watch = objects.watchDeadline(slot.work, end);
        // Shared deadline can expire during a sibling operation while
        // the native future is stalled. Never detach a successor's wait.
        lease.expired.then((_) {
          if (identical(slot.pending, wait)) wait.cut();
        }).ignore();
        if (wait.retired ||
            !_current(slot) ||
            objects.remainingUntil(end) <= Duration.zero ||
            lease.retired ||
            elapsed.elapsed >= remaining ||
            !_held(slot) ||
            !identical(slot.pending, wait))
          objects.deny();
        _permits[permit] = true;
        return wait.wait(
          _native.put(_ticket, slot.work, item, permit, offset, bytes),
          () =>
              _current(slot) &&
              end.isAfter(objects.read().owner.utc) &&
              objects.remainingUntil(end) > Duration.zero &&
              !lease.retired &&
              elapsed.elapsed < remaining &&
              identical(slot.pending, wait) &&
              _held(slot),
        );
      });
      final proof = await pending;
      return _call<PartProof>(() {
        if (!_held(slot) ||
            !proof.verified ||
            !identical(permit, proof.permit) ||
            proof.object != item.object ||
            proof.offset != offset ||
            proof.bytes != bytes ||
            !end!.isAfter(objects.read().owner.utc) ||
            !_current(slot) ||
            objects.remainingUntil(end) <= Duration.zero ||
            elapsed.elapsed >= remaining ||
            watch!.retired ||
            wait.retired ||
            !_held(slot) ||
            !identical(slot.pending, wait) ||
            !slot.unique.add(proof.handle))
          objects.deny();
        slot.parts.add(proof.handle);
        slot.offset += bytes;
        accepted = true;
        return PartProof(proof.object, offset, bytes, proof.verified, permit);
      });
    } finally {
      watch?.dispose();
      elapsed.stop();
      if (identical(slot.pending, wait)) slot.pending = null;
      if (!accepted) _drop(slot);
    }
  }

  @override
  Future<String> inventory(Prepared item) async {
    final slot = _claim(item), wait = slot.pending!;
    slot.finalized = true;
    var complete = false;
    MediaWork? child;
    try {
      final result = _call(() {
        if (slot.offset != item.cipherBytes ||
            slot.parts.isEmpty ||
            slot.parts.length != (item.cipherBytes - 1) ~/ item.chunk + 1 ||
            !_current(slot))
          objects.deny();
        // Each allocation can publish exactly once. The immutable manifest
        // gets a child allocation pinned to this exact envelope and work.
        final task = objects.begin(slot.work.read.owner.session);
        child = task;
        objects.bindClaim(
          task,
          parent: item.envelope,
          previous: slot.work,
          detached: (_) {
            slot.retireChild(task);
            wait.cut();
          },
        );
        if (!_current(slot) || !task.current() || !_held(slot)) objects.deny();
        return wait.wait(
          _native.inventory(
            _ticket,
            task,
            item,
            List<Object>.unmodifiable(slot.parts),
          ),
          () => _current(slot) && task.current() && _held(slot),
        );
      });
      final manifest = await result;
      _call(() {
        if (!mediaId(manifest) ||
            manifest == item.object ||
            manifest == item.envelope ||
            !_current(slot))
          objects.deny();
        // Publish the child identity only after the owner registry has
        // reserved its name. A failed adoption must not mask another ID.
        objects.adopt(child!, [manifest]);
        slot.inventory = child;
        slot.manifest = manifest;
        if (!_current(slot)) objects.deny();
      });
      complete = true;
      return manifest;
    } finally {
      slot.pending = null;
      if (!complete) {
        try {
          if (!slot.retiredChild) _drop(slot);
        } finally {
          if (child != null) objects.abort(child!);
        }
      }
    }
  }

  @override
  void release(String handle) {
    final parent = _uploads[handle];
    if (parent != null) {
      _drop(parent);
      return;
    }
    final slot = _uploads.values.where((s) => s.manifest == handle).firstOrNull;
    if (slot != null) {
      // Keep the issued name as a tombstone until envelope teardown.
      // Repeated releases and reentrant permits cannot be redirected to
      // a source, an edit or the parent itself. Revoking the parent still
      // closes every retained descendant in the object registry.
      final child = slot.inventory;
      if (child == null) return;
      slot.retireChild(child);
      objects.abort(child);
      return;
    }
    picker.release(handle);
  }

  @override
  void cancel() {
    if (_cancelling) return;
    _cancelling = true;
    ++_turn;
    try {
      // A panel can cancel without losing the ticket. Only the owner
      // registry may retire all viewers, library requests and recordings.
      final jobs = <MediaWork>[];
      for (final wait in _encoding.values) {
        wait.cut();
        final work = wait.work;
        if (work != null) jobs.add(work);
      }
      for (final slot in _uploads.values) {
        slot.pending?.cut();
        jobs.add(slot.work);
      }
      _encoding.clear();
      _uploads.clear();
      try {
        picker.cancel();
      } finally {
        objects.releaseClaims(const {}, jobs);
      }
    } finally {
      _cancelling = false;
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    cancel();
  }
}
