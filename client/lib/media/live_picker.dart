import 'dart:async';

import 'package:flutter/widgets.dart' show Widget;

import '../chat/session.dart' show ChatSession;
import '../features/pane.dart' show AttachmentPort, LocalAsset, Destination;
import 'controller.dart';
import 'live_objects.dart';

/// OS selection requires an explicit authorized user action. Camera results
/// stay private. Preview/edit handles are bound to their input and history.
typedef PickerPrimitives = ({
  Future<List<LocalAsset>> Function(Object, MediaWork, String, String) choose,
  Future<LocalAsset> Function(Object, MediaWork, bool) capture,
  Destination? Function(Object, MediaOwner, String) target,
  Future<String?> Function(Object, MediaWork, LocalAsset, Tool, List<Edit>)
  edit,
  Widget? Function(Object, MediaRead, LocalAsset, List<Edit>) preview,
});

// One claim per opaque name, including siblings in a single picker job.
// Predecessors are object identities. A new read never recreates a claim.
final class _Claim {
  _Claim.source(this.name, this.work)
    : parent = null,
      tool = null,
      guard = null;
  _Claim.step(this.name, this.work, this.parent, this.tool, this.guard);

  final String name;
  final MediaWork work;
  final _Claim? parent;
  final Tool? tool;
  final _Guard? guard;
  bool _lost = false;
  bool get live => !_lost && (guard?.live ?? true);

  bool _contains(_Claim other) {
    _Claim? step = this;
    while (step != null) {
      if (identical(step, other)) return true;
      step = step.parent;
    }
    return false;
  }

  bool overlaps(_Claim other) => _contains(other) || other._contains(this);

  void revoke() {
    _lost = true;
    guard?.revoke();
  }
}

typedef _Asset = ({LocalAsset asset, Destination? target, _Claim claim});

final class _History {
  _History(this.source, this.turn, Iterable<_Claim> path)
    : path = List<_Claim>.unmodifiable(path);
  final _Asset source;
  final int turn;
  final List<_Claim> path;
  _Claim get tail => path.last;
  late final members = Map<String, MediaWork>.unmodifiable({
    for (final claim in path) claim.name: claim.work,
  });
  _History append(_Claim child) => _History(source, turn, [...path, child]);
}

// Every view of a provider grant shares the same irreversible fence. Adoption
// runs inside it so a nested check cannot silently interrupt the final handoff.
final class _Guard {
  _Guard(this._blocked, this._validate, [this._onLoss]);
  final bool Function() _blocked;
  final bool Function() _validate;
  final void Function()? _onLoss;
  bool _lost = false, _checking = false;

  bool get live => !_lost;
  bool permits(_Guard? validator) =>
      live && (!_checking || identical(this, validator));
  Completer<void>? _cut;

  void revoke() {
    if (_lost) return;
    _lost = true;
    _cut?.complete();
  }

  // Attach before dispatch. A revoked camera, selection or edit must
  // release its waiter even when the provider never settles its future.
  Future<T> dispatch<T>(Future<T> Function() send) {
    if (_cut != null || !current()) throw StateError('Inactive picker');
    final cut = _cut = Completer<void>();
    final waiting = Future.any<T>([
      send(),
      cut.future.then<T>((_) => throw StateError('Picker cancelled')),
    ]);
    if (!current()) {
      waiting.ignore();
      throw StateError('Inactive picker');
    }
    return waiting.whenComplete(() {
      _cut = null;
    });
  }

  void _fail() {
    if (_lost) return;
    revoke();
    try {
      _onLoss?.call();
    } catch (_) {
      // Local claims were detached before native disposal. A provider
      // predicate must return false even if that disposal threw.
    }
  }

  bool current() {
    // A different in-flight authority probe can temporarily forbid observation.
    // Only checking this grant recursively constitutes a loss of this grant.
    if (!_checking && _blocked()) return false;
    return _check(null);
  }

  bool commit(void Function() adopt) => _check(adopt);

  bool _check(void Function()? adopt) {
    if (_lost || _checking) {
      _fail();
      return false;
    }
    var ok = false;
    _checking = true;
    try {
      adopt?.call();
      ok = !_lost && _validate() && !_lost;
      return ok;
    } catch (_) {
      return false;
    } finally {
      if (!ok) _fail();
      _checking = false;
    }
  }
}

final class LivePicker implements AttachmentPort {
  LivePicker(this.objects, this._native);
  final LiveObjects objects;
  final PickerPrimitives _native;
  final _assets = <String, _Asset>{};
  final _edits = <String, _Claim>{};
  final _jobs = Map<Object, MediaWork>.identity();
  final _encoders = Map<Object, ({MediaWork work, String room})>.identity();
  // A stack entry spans a synchronous call, including provider handoff
  // and cleanup. It belongs to a claim, never to a name or a batch handle.
  // Two branches that have diverged can still be used independently.
  final _calls = <_Claim>[];
  final _checks = <_Claim>[];
  final _copying = Set<_Claim>.identity();
  final _rooms = <String>{};
  bool get _blocked => _cancelling || objects.dispatchBlocked;
  bool _busy(_Claim tail) => _blocked || _calls.any(tail.overlaps);

  T _during<T>(_Claim tail, T Function() action) {
    _calls.add(tail);
    try {
      return action();
    } finally {
      _calls.removeLast();
    }
  }

  // A caller-controlled list can invoke callbacks while being copied.
  // Reserve only its source until we know the exact immutable path.
  List<Edit>? _snapshot(_Claim? source, List<Edit> input) {
    if (source == null || _blocked || !_copying.add(source)) return null;
    try {
      return objects.snapshot(() => List<Edit>.unmodifiable(input));
    } finally {
      _copying.remove(source);
    }
  }

  Object? _choosing;
  Destination? _choosingTarget;

  // The registry has already invalidated the complete dependency closure.
  // This callback only drops local projections, including provisional ones.
  void _detached(MediaWork work, String? name) {
    if (name != null) {
      final claim = _claim(name);
      if (claim != null && identical(claim.work.handle, work.handle)) {
        claim.revoke();
        _assets.remove(name);
        _edits.remove(name);
      }
      return;
    }
    if (identical(_choosing, work.handle)) {
      _choosing = null;
      _choosingTarget = null;
    }
    _jobs.remove(work.handle);
    bool remove(_Claim claim) {
      if (!identical(claim.work.handle, work.handle)) return false;
      claim.revoke();
      return true;
    }

    _assets.removeWhere((_, a) => remove(a.claim));
    _edits.removeWhere((_, e) => remove(e));
  }

  int _turn = 0;
  bool _cancelling = false;
  bool _valid(int turn) => turn == _turn && !_cancelling;
  Object get _ticket => objects.ticket;

  void _check(LocalAsset item) {
    if (!mediaId(item.handle) ||
        item.bytes <= 0 ||
        item.bytes > 2000000000 ||
        item.height < 0 ||
        item.kind == 'video' && item.height == 0 ||
        !mediaKinds.contains(item.kind) ||
        item.label.trim().isEmpty ||
        _assets.containsKey(item.handle) ||
        _edits.containsKey(item.handle))
      objects.deny();
  }

  Future<T> _acquire<T>(
    ChatSession? session,
    String? room,
    String source,
    bool? video,
    T Function(List<LocalAsset>) result,
  ) async {
    final turn = _turn;
    if (_blocked ||
        _choosing != null ||
        !_valid(turn) ||
        room != null &&
            (!mediaId(room) ||
                !const {'gallery', 'files', 'drop', 'paste'}.contains(source)))
      objects.deny();
    // The first lookup, native picker and final handoff share one grant.
    final work = objects.begin(session);
    final members = <String, MediaWork>{};
    late final Destination? target;
    late final _Guard guard;
    bool active() =>
        _valid(turn) &&
        guard.live &&
        identical(_choosing, work.handle) &&
        _jobs.containsKey(work.handle) &&
        objects.pending(work);
    guard = _Guard(
      () => _blocked,
      () =>
          !_blocked &&
          active() &&
          work.current() &&
          active() &&
          (members.isEmpty
              ? target == null || _preflight(work.read.owner, target, turn)
              : objects.checkClaims(
                  members,
                  requester: work.read.owner,
                  target: target,
                  linked: active,
                )) &&
          active(),
      () => objects.abort(work),
    );
    var kept = false;
    try {
      if (!_valid(turn) || _choosing != null) objects.deny();
      _choosing = work.handle;
      _jobs[work.handle] = work;
      target = room == null ? null : _destination(work.read, room, turn);
      if (room != null && target == null || !active()) objects.deny();
      _choosingTarget = target;
      final request = objects.bindClaim(
        work,
        target: target,
        current: guard.current,
        detached: (name) {
          if (name == null) guard.revoke();
          _detached(work, name);
        },
      );
      final supplied = video == null
          ? await guard.dispatch(
              () => _native.choose(_ticket, request, room!, source),
            )
          : [
              await guard.dispatch(
                () => _native.capture(_ticket, request, video),
              ),
            ];
      if (!active() || !guard.current()) objects.deny();
      final items = objects.snapshot(
        () => List<LocalAsset>.unmodifiable(supplied),
      );
      if (!active()) objects.deny();
      for (final item in items) {
        _check(item);
        if (video != null && item.kind != (video ? 'video' : 'image') ||
            source == 'gallery' && item.kind != 'image' && item.kind != 'video')
          objects.deny();
      }
      // Reserve names while _jobs keeps them invisible to consumers. A
      // synchronous release during adoption must still be able to revoke one.
      for (final item in items) {
        _assets[item.handle] = (
          asset: item,
          target: target,
          claim: _Claim.source(item.handle, work),
        );
      }
      bool reserved() => items.every(
        (a) => identical(_assets[a.handle]?.claim.work.handle, work.handle),
      );
      if (!guard.current() || !reserved()) objects.deny();
      final value = result(items);
      if (!guard.commit(() {
        if (items.isNotEmpty) {
          objects.adopt(work, items.map((a) => a.handle));
          for (final item in items) {
            members[item.handle] = work;
          }
        }
        if (room != null) {
          final now = _destination(work.read, room, turn);
          final original = target;
          if (original == null ||
              now == null ||
              !_sameTarget(original, now) ||
              !items.every(
                (a) =>
                    original.kinds.contains(a.kind) &&
                    now.kinds.contains(a.kind),
              ))
            objects.deny();
        }
      }))
        objects.deny();
      if (!reserved()) objects.deny();
      kept = items.isNotEmpty;
      return value;
    } finally {
      guard.revoke();
      if (identical(_choosing, work.handle)) {
        _choosing = null;
        _choosingTarget = null;
      }
      _jobs.remove(work.handle);
      if (!kept) {
        _assets.removeWhere(
          (_, a) => identical(a.claim.work.handle, work.handle),
        );
        objects.abort(work);
      }
    }
  }

  Future<String> capture(bool video) => _acquire<String>(
    null,
    null,
    'camera',
    video,
    (items) => items.single.handle,
  );

  @override
  Future<List<LocalAsset>> pick(
    ChatSession session,
    String room,
    String source,
  ) =>
      _acquire<List<LocalAsset>>(session, room, source, null, (items) => items);

  @override
  Future<LocalAsset?> describe(ChatSession session, String capture) async {
    if (_blocked) return null;
    final found = _assets[capture];
    if (found == null || found.target != null) return null;
    final history = _history(
      found.asset,
      const [],
      _turn,
      found.claim,
      session,
    );
    if (history == null) return null;
    return _during<LocalAsset?>(history.tail, () {
      final read = _read(history, session);
      if (read == null || !_validate(history, read)) return null;
      return found.asset;
    });
  }

  @override
  Future<Destination?> destination(ChatSession session, String room) async {
    final turn = _turn;
    if (_blocked || !mediaId(room) || _rooms.contains(room)) return null;
    return _destination(objects.read(session), room, turn);
  }

  bool _sameTarget(Destination a, Destination b) =>
      a.id == b.id &&
      a.version == b.version &&
      a.kinds.length == b.kinds.length &&
      a.kinds.containsAll(b.kinds);

  bool _preflight(MediaOwner owner, Destination target, int turn) =>
      _valid(turn) && objects.targetCurrent(owner, target) && _valid(turn);

  // The picker is the only observer of a missing native room descriptor.
  // Revoke exactly its own bound grants, including a pending selection.
  void _roomMissing(String room) {
    final assets = <String, MediaWork>{
      for (final a in _assets.values)
        if (a.target?.id == room) a.claim.name: a.claim.work,
    };
    final job = _jobs[_choosing];
    objects.releaseClaims(assets, [
      if (job != null && _choosingTarget?.id == room) job,
      for (final e in _encoders.values)
        if (e.room == room) e.work,
    ]);
  }

  Destination? _destination(MediaRead read, String room, int turn) {
    if (_blocked || !_rooms.add(room)) return null;
    try {
      return _resolve(read, room, turn);
    } finally {
      _rooms.remove(room);
    }
  }

  Destination? _resolve(MediaRead read, String room, int turn) {
    bool active() => _valid(turn) && read.current() && _valid(turn);
    if (!mediaId(room) || !active()) return null;
    final Destination? target;
    try {
      target = objects.snapshot(() {
        final result = _native.target(_ticket, read.owner, room);
        return result == null || result.id != room
            ? null
            : freezeTarget(result);
      });
    } catch (_) {
      if (active()) _roomMissing(room);
      rethrow;
    }
    // A reentrant release of this request says nothing about the room.
    if (!active()) return null;
    if (target == null) {
      _roomMissing(room);
      return null;
    }
    // A newly signed policy can retire older grants and invoke teardown.
    // Recheck this exact read after those callbacks before returning it.
    return _preflight(read.owner, target, turn) &&
            active() &&
            _preflight(read.owner, target, turn)
        ? target
        : null;
  }

  // Validate untrusted arguments first. A wrong room, session, original,
  // tool, duplicate, reordered step or forged branch revokes nothing.
  _History? _history(
    LocalAsset file,
    List<Edit> edits,
    int turn,
    _Claim? original, [
    ChatSession? session,
  ]) {
    final source = _assets[file.handle];
    if (source == null ||
        source.asset != file ||
        !_valid(turn) ||
        !identical(source.claim, original) ||
        _copying.contains(source.claim) ||
        _jobs.containsKey(source.claim.work.handle) ||
        session != null &&
            !identical(session, source.claim.work.read.owner.session)) {
      return null;
    }
    final path = [source.claim];
    for (final e in edits) {
      final step = _edits[e.handle];
      if (step == null ||
          _jobs.containsKey(step.work.handle) ||
          step.tool != e.tool ||
          !identical(step.parent, path.last))
        return null;
      path.add(step);
    }
    if (_busy(path.last)) return null;
    final history = _History(source, turn, path);
    if (_linked(history)) return history;
    _discardBroken(history);
    return null;
  }

  _Claim? _claim(String name) => _assets[name]?.claim ?? _edits[name];

  // This entire pass is callback-free, including the retained guard for
  // each edit. Never call ancestors' current() predicates recursively.
  bool _linked(_History history, [_Guard? validator]) {
    if (!_valid(history.turn) ||
        !identical(history.path.first, history.source.claim))
      return false;
    _Claim? previous;
    for (final claim in history.path) {
      if (!identical(_claim(claim.name), claim) ||
          !identical(claim.parent, previous) ||
          !claim.live ||
          claim.guard?.permits(validator) == false ||
          !objects.holds(claim.name, claim.work))
        return false;
      previous = claim;
    }
    return true;
  }

  void _discardBroken(_History history) {
    for (final claim in history.path) {
      if (!identical(_claim(claim.name), claim)) return;
      if (!claim.live || !objects.holds(claim.name, claim.work)) {
        _drop([claim]);
        return;
      }
    }
  }

  MediaRead? _read(_History history, ChatSession session) {
    try {
      return objects.read(session);
    } catch (_) {
      _discardBroken(history);
      return null;
    }
  }

  bool _validate(
    _History history,
    MediaRead grant, {
    bool Function()? active,
    _Guard? validator,
    Destination? target,
  }) {
    // A provider may ask its own grant for current() while rendering or
    // editing. Only recursive validation is forbidden. A retained check
    // also protects against minting a fresh public guard from a callback.
    final tail = history.tail;
    if (_blocked || _checks.any(tail.overlaps)) return false;
    _checks.add(tail);
    try {
      return _during(
        tail,
        () => _verify(
          history,
          grant,
          active: active,
          validator: validator,
          target: target,
        ),
      );
    } finally {
      _checks.removeLast();
    }
  }

  bool _verify(
    _History history,
    MediaRead grant, {
    bool Function()? active,
    _Guard? validator,
    Destination? target,
  }) {
    final pinned = history.source.target;
    if (pinned != null && target != null && !_sameTarget(pinned, target)) {
      _drop([history.source.claim]);
      return false;
    }
    bool linked() => (active?.call() ?? true) && _linked(history, validator);
    var ok = false;
    try {
      ok =
          linked() &&
          grant.current() &&
          linked() &&
          objects.checkClaims(
            history.members,
            requester: grant.owner,
            target: pinned ?? target,
            linked: linked,
            optionalTarget: pinned == null && target != null,
          ) &&
          linked();
      return ok;
    } finally {
      if (!ok) _discardBroken(history);
    }
  }

  void acceptRecording(
    MediaWork work,
    LocalAsset file,
    String room, {
    void Function()? onLoss,
  }) {
    // A forged, borrowed or duplicate grant does not transfer ownership.
    if (_blocked ||
        !objects.unclaimed(work) ||
        _jobs.containsKey(work.handle) ||
        _assets.values.any(
          (a) => identical(a.claim.work.handle, work.handle),
        ) ||
        _edits.values.any((e) => identical(e.work.handle, work.handle))) {
      objects.deny();
    }
    final turn = _turn;
    var kept = false;
    _jobs[work.handle] = work;
    final claim = _Claim.source(file.handle, work);
    try {
      if (_blocked ||
          file.kind != 'voice' ||
          !_valid(turn) ||
          !objects.pending(work)) {
        objects.deny();
      }
      _check(file);
      final target = _destination(work.read, room, turn);
      if (target == null || !target.kinds.contains(file.kind)) objects.deny();
      _check(file);
      objects.bindClaim(
        work,
        target: target,
        detached: (name) {
          _detached(work, name);
          if (name == null) onLoss?.call();
        },
      );
      final _Asset source = (asset: file, target: target, claim: claim);
      _assets[file.handle] = source;
      objects.adopt(work, [file.handle]);
      if (!_validate(_History(source, turn, [claim]), work.read)) {
        objects.deny();
      }
      kept = true;
    } finally {
      _jobs.remove(work.handle);
      if (!kept) {
        claim.revoke();
        if (identical(_assets[file.handle]?.claim, claim)) {
          _assets.remove(file.handle);
        }
        objects.abort(work);
      }
    }
  }

  bool allows(Selection selection, String room) =>
      _selection(selection, room, null);

  // The encoder follows the selected branch until the envelope and its
  // inventory are released. Losing a sibling in a batch has no effect.
  void bindEncoding(
    MediaWork work,
    Selection selection,
    String room,
    void Function(String?) detached,
  ) {
    if (!objects.unclaimed(work) || !objects.pending(work)) objects.deny();
    final ok = _selection(selection, room, (tail, target) {
      objects.bindEncoding(
        work,
        tail.name,
        tail.work,
        target,
        detached: (name) {
          if (name == null) _encoders.remove(work.handle);
          detached(name);
        },
      );
      _encoders[work.handle] = (work: work, room: room);
    });
    if (!ok || !objects.pending(work)) objects.deny();
  }

  bool _selection(
    Selection selection,
    String room,
    void Function(_Claim, Destination)? bind,
  ) {
    final turn = _turn;
    if (_blocked) return false;
    final stored = _assets[selection.handle];
    if (!mediaId(room) ||
        stored == null ||
        stored.target != null && stored.target!.id != room ||
        stored.asset.kind != selection.kind ||
        selection.kind == 'video' &&
            (selection.height <= 0 || selection.height > stored.asset.height)) {
      return false;
    }
    final edits = _snapshot(stored.claim, selection.edits);
    if (edits == null) return false;
    final history = _history(stored.asset, edits, turn, stored.claim);
    if (history == null) return false;
    return _during<bool>(history.tail, () {
      final read = stored.claim.work.read;
      try {
        // Authority for the entire source path precedes even the room
        // lookup. Recheck after it with the exact proposed destination.
        if (!_validate(history, read)) return false;
        final target = _destination(read, room, turn);
        if (target == null ||
            !target.kinds.contains(selection.kind) ||
            !_validate(history, read, target: target))
          return false;
        bind?.call(history.tail, target);
        return _linked(history);
      } finally {
        if (!_linked(history)) _discardBroken(history);
      }
    });
  }

  @override
  Future<String?> edit(
    ChatSession session,
    LocalAsset file,
    Tool tool,
    List<Edit> previous,
  ) async {
    if (_blocked || file.kind != 'image') return null;
    final turn = _turn;
    final original = _assets[file.handle]?.claim;
    final edits = _snapshot(original, previous);
    if (edits == null) return null;
    final parent = _history(file, edits, turn, original, session);
    if (parent == null) return null;
    _calls.add(parent.tail);
    try {
      final MediaWork work;
      try {
        work = objects.begin(session);
      } catch (_) {
        _discardBroken(parent);
        return null;
      }
      _History lineage = parent;
      _Claim? reserved;
      var kept = false;
      late final _Guard guard;
      bool active() =>
          guard.live &&
          objects.pending(work) &&
          (kept || _jobs.containsKey(work.handle)) &&
          (reserved == null || identical(_edits[reserved.name], reserved));
      guard = _Guard(
        () => _blocked,
        () => _validate(lineage, work.read, active: active, validator: guard),
        () {
          try {
            final child = reserved;
            if (child != null) _drop([child]);
          } finally {
            if (!kept) {
              _jobs.remove(work.handle);
              objects.abort(work);
            }
          }
        },
      );
      _jobs[work.handle] = work;
      try {
        final request = objects.bindClaim(
          work,
          parent: parent.tail.name,
          previous: parent.tail.work,
          current: guard.current,
          detached: (name) {
            if (name == null) guard.revoke();
            _detached(work, name);
          },
        );
        final result = guard.dispatch(
          () => _native.edit(_ticket, request, file, tool, edits),
        );
        // No synchronous provider remains on the stack during a normal
        // asynchronous wait. Re-enter for the result and every failure path.
        _calls.removeLast();
        final String? id;
        late final bool conflict;
        try {
          id = await result;
        } finally {
          conflict = _busy(parent.tail);
          _calls.add(parent.tail);
        }
        if (conflict || !guard.current()) objects.deny();
        if (id == null) return null;
        if (!active() || !_valid(turn) || !mediaId(id) || _claim(id) != null)
          objects.deny();
        final child = _Claim.step(id, work, parent.tail, tool, guard);
        reserved = child;
        _edits[id] = child;
        if (!guard.current()) objects.deny();
        if (!guard.commit(() {
          objects.adopt(work, [child.name]);
          // One irreversible transition. Both provider predicates now check
          // the adopted child together with its entire original lineage.
          lineage = parent.append(child);
        }))
          objects.deny();
        kept = true;
        return id;
      } finally {
        _jobs.remove(work.handle);
        if (!kept) {
          guard.revoke();
          final child = reserved;
          if (child != null && identical(_edits[child.name], child)) {
            _edits.remove(child.name);
            child.revoke();
          }
          objects.abort(work);
        }
      }
    } finally {
      _calls.removeLast();
    }
  }

  @override
  Widget? preview(ChatSession session, LocalAsset file, List<Edit> edits) {
    if (_blocked) return null;
    final turn = _turn;
    final original = _assets[file.handle]?.claim;
    final previous = _snapshot(original, edits);
    if (previous == null) return null;
    final history = _history(file, previous, turn, original, session);
    if (history == null) return null;
    return _during<Widget?>(history.tail, () {
      final grant = _read(history, session);
      if (grant == null) return null;
      late final _Guard guard;
      guard = _Guard(
        () => _blocked,
        () => _validate(history, grant, active: () => guard.live),
      );
      var kept = false;
      try {
        if (!guard.current()) return null;
        final result = _native.preview(
          _ticket,
          (owner: grant.owner, current: guard.current),
          file,
          previous,
        );
        if (result == null || !guard.current()) return null;
        kept = true;
        return result;
      } finally {
        if (!kept) guard.revoke();
      }
    });
  }

  void release(String name) {
    final claim = _claim(name);
    if (claim != null) _drop([claim]);
  }

  void _drop(Iterable<_Claim> claims) {
    final allocated = <String, MediaWork>{};
    final pending = <MediaWork>[];
    for (final claim in claims) {
      if (!identical(_claim(claim.name), claim)) continue;
      claim.revoke();
      _assets.remove(claim.name);
      _edits.remove(claim.name);
      allocated[claim.name] = claim.work;
      if (_jobs.containsKey(claim.work.handle)) pending.add(claim.work);
    }
    objects.releaseClaims(allocated, pending);
  }

  void cancel() {
    if (_cancelling) return;
    _cancelling = true;
    ++_turn;
    try {
      _choosing = null;
      _choosingTarget = null;
      final pending = [
        ..._jobs.values,
        for (final encoder in _encoders.values) encoder.work,
      ];
      _encoders.clear();
      final allocated = <String, MediaWork>{
        for (final e in _assets.entries) e.key: e.value.claim.work,
        for (final e in _edits.entries) e.key: e.value.work,
      };
      for (final entry in _assets.values) {
        entry.claim.revoke();
      }
      for (final claim in _edits.values) {
        claim.revoke();
      }
      _jobs.clear();
      _assets.clear();
      _edits.clear();
      objects.releaseClaims(allocated, pending);
    } finally {
      _cancelling = false;
    }
  }
}
