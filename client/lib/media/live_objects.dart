import 'dart:async';

import '../access/controller.dart' show Stamp;
import '../chat/session.dart' show ChatSession;
import '../features/pane.dart' show Destination;

typedef MediaOwner = ({
  Object lease,
  ChatSession session,
  Stamp stamp,
  int epoch,
  DateTime utc,
});
typedef MediaRead = ({MediaOwner owner, bool Function() current});
typedef MediaWork = ({Object handle, MediaRead read, bool Function() current});

/// The session binding comes from the authenticated host, never the first
/// caller. Handles are unguessable, ticket-bound, private and never recycled.
/// abort fences even a partially allocated operation and its late callbacks.
/// discard only drops a member of that allocation. Durable writes survive it.
typedef ObjectPrimitives = ({
  MediaOwner? Function(Object) owner,
  bool Function(Object, Object, MediaOwner, String) owns,
  // Atomic, synchronous final observation of the complete allocation set,
  // live installation, current lease and stamp. No callbacks or mutation.
  // In the same atomic observation, a non-null target must match the
  // authenticated room id, policy version and exact allowed kinds. Empty
  // handles are permitted only for preflight with an explicit destination.
  bool Function(Object, MediaOwner, Map<String, Object>, Destination?) ownsAll,
  void Function(Object, Object, String) discard,
  void Function(Object, Object) abort,
  void Function(Object) retire,
});

bool mediaId(String value) =>
    value.isNotEmpty && value.trim() == value && !value.contains('\u0000');
const mediaKinds = {'image', 'video', 'file', 'voice'};
Destination freezeTarget(Destination value) {
  final kinds = Set<String>.unmodifiable(value.kinds);
  if (!mediaId(value.id) ||
      value.title.trim().isEmpty ||
      value.version < 1 ||
      value.version > 9007199254740991 ||
      kinds.isEmpty ||
      !kinds.every((kind) => mediaKinds.contains(kind) || kind == 'link'))
    throw const FormatException();
  return (
    id: value.id,
    title: value.title,
    version: value.version,
    kinds: kinds,
  );
}

typedef _Member = ({String id, MediaWork work});
typedef _Binding = ({
  Destination? target,
  _Member? parent,
  MediaWork provider,
  void Function(String?) detached,
});

// One registry entry owns a batch from begin() until the last sibling is
// gone. An edit binds to an exact, already published predecessor. Binding
// is single-assignment and precedes the first provider handoff.
final class _Allocation {
  _Allocation(this.work, this.live);
  final MediaWork work;
  final bool Function() live;
  _Binding? binding;
  bool adopting = false;
  bool revoked = false;
}

/// A watch may shorten a permit. It cannot validate or extend one.
/// Use the root scheduling primitives so an observation never invokes a
/// provider's zone timer factory while updating the ticket clock.
final class MediaDeadline {
  MediaDeadline._(this._scope, this._handle, this._end);
  final LiveObjects _scope;
  final Object _handle;
  final DateTime _end;
  final _signal = Zone.root.run(() => Completer<void>());
  final _elapsed = Stopwatch()..start();
  Duration? _limit;
  Timer? _alarm;
  Future<void> get expired => _signal.future;
  bool get retired {
    final limit = _limit;
    return _signal.isCompleted || limit == null || _elapsed.elapsed >= limit;
  }

  void _observe(DateTime utc) {
    if (_signal.isCompleted) return;
    final age = _elapsed.elapsed;
    final candidate = age + _end.difference(utc);
    if (_limit == null || candidate < _limit!) {
      _limit = candidate;
      _arm();
    } else if (retired) {
      dispose();
    }
  }

  void _arm() {
    _alarm?.cancel();
    if (_signal.isCompleted) return;
    final left = _limit! - _elapsed.elapsed;
    if (left <= Duration.zero) {
      dispose();
      return;
    }
    // Re-check on wake since timers may round down to milliseconds.
    try {
      _alarm = Zone.root.createTimer(
        left < const Duration(milliseconds: 1)
            ? const Duration(milliseconds: 1)
            : left, _arm);
    } catch (_) {
      dispose();
    }
  }

  void dispose() {
    if (_signal.isCompleted) return;
    _scope._root._deadlines.remove(this);
    _alarm?.cancel();
    _alarm = null;
    _elapsed.stop();
    _signal.complete();
  }
}

final class LiveObjects {
  LiveObjects(this.ticket, this._current, this._native)
    : _parent = null,
      _parentLive = null;
  LiveObjects._child(
    LiveObjects parent,
    ({MediaRead read, bool Function() live}) grant,
  ) : ticket = parent.ticket,
      _current = grant.read.current,
      _parentLive = grant.live,
      _native = parent._native,
      _parent = parent;
  final LiveObjects? _parent;
  final bool Function()? _parentLive;
  bool get _available =>
      !_closed && !_cancelling && (_parentLive?.call() ?? true);
  final _children = Set<LiveObjects>.identity();

  // A submitted recording has its own cancellation domain. Disposing its
  // MediaController cannot cancel an unrelated picker or another recording.
  LiveObjects recordingScope() {
    final child = LiveObjects._child(this, _grant(null, inherited: true));
    _children.add(child);
    return child;
  }

  final Object ticket;
  final bool Function() _current;
  final ObjectPrimitives _native;
  // A member can lose its read turn while another member is checked. Keep
  // the local (callback-free) part of every grant for the final observation.
  final _pending = Map<Object, _Allocation>.identity();
  final _checking = <String>{};
  final _checkingRooms = <String>{};
  // A fresh read can have a different trusted clock sample from the work.
  // Remember issued samples weakly so a copied identity with a fabricated
  // timestamp cannot stand in for a requester.
  final _ownerTurns = Expando<int>();
  final _members = <String, MediaWork>{};
  // LocalAsset and Selection cross the UI boundary by value. Reject reuse
  // of an opaque name even after release, for the lifetime of this scope.
  final _issued = <String>{};
  bool _closed = false, _reading = false, _cancelling = false;
  // The ticket also owns the recording scopes. A direct probe on any
  // one of them may call back into another picker before there is a local
  // picker stack frame. Block fresh dispatch for this synchronous interval
  // only. Cleanup must remain callable even from within a probe.
  int _observing = 0;
  bool get dispatchBlocked =>
      _closed ||
      _cancelling ||
      _reading ||
      _checking.isNotEmpty ||
      _checkingRooms.isNotEmpty ||
      _root._observing != 0 ||
      (_parent?.dispatchBlocked ?? false);

  T _fenced<T>(T Function() action) {
    final root = _root;
    ++root._observing;
    try {
      return action();
    } finally {
      --root._observing;
    }
  }

  // Untrusted collection iterators and room descriptors are callouts too.
  T snapshot<T>(T Function() action) {
    if (dispatchBlocked) deny();
    return _fenced(action);
  }

  int _turn = 0;
  DateTime? _clock;
  DateTime? _latestTicketUTC;
  final _deadlines = Set<MediaDeadline>.identity();

  MediaDeadline watchDeadline(MediaWork work, DateTime end) {
    if (dispatchBlocked || !pending(work) || remainingUntil(end) <= Duration.zero) deny();
    final root = _root;
    final watch = MediaDeadline._(this, work.handle, end);
    root._deadlines.add(watch);
    watch._observe(root._latestTicketUTC!);
    return watch;
  }

  // Local upper bound only. Each child observes this same ticket and
  // native clock. A caller must still verify ownership and its elapsed
  // timer. Never probe a provider from the final deadline comparison.
  Duration remainingUntil(DateTime deadline) {
    final root = _root;
    final latest = root._latestTicketUTC;
    if (latest == null ||
        _observed == null ||
        root._observed == null ||
        dispatchBlocked ||
        !deadline.isUtc ||
        !latest.isBefore(deadline)) {
      return Duration.zero;
    }
    return deadline.difference(latest);
  }
  Never deny() => throw StateError('Private media unavailable');

  // An observed lease change fences old reads even when the host later
  // presents the same identity again. A caller's requested session is never
  // used to decide whether the host lost authority.
  MediaOwner? _observed;
  MediaOwner? _owner() {
    if (!_available || _reading) return null;
    _reading = true;
    final turn = _turn;
    try {
      final value = _fenced(_observe);
      if (!_available || turn != _turn) return null;
      final old = _observed;
      if (old != null && (value == null || !_sameOwner(old, value))) {
        _observed = null;
        cancel();
        return null;
      }
      if (value != null) {
        _ownerTurns[value.utc] = turn;
        final root = _root;
        final latest = root._latestTicketUTC;
        if (latest == null || value.utc.isAfter(latest)) {
          root._latestTicketUTC = value.utc;
          for (final watch in root._deadlines.toList(growable: false)) {
            watch._observe(value.utc);
          }
        }
      }
      return _observed = value;
    } finally {
      _reading = false;
    }
  }

  MediaOwner? _observe() {
    try {
      if (!_current() || _closed) return null;
      final value = _native.owner(ticket);
      if (value == null ||
          !value.stamp.valid ||
          !value.utc.isUtc ||
          _clock != null && value.utc.isBefore(_clock!) ||
          value.epoch != value.session.epoch ||
          !value.session.gate.bindDataRead()(
            value.stamp,
            value.stamp.generation,
          ) ||
          !_current() ||
          _closed ||
          value.epoch != value.session.epoch)
        return null;
      _clock = value.utc;
      return value;
    } catch (_) {
      return null;
    }
  }

  MediaRead read([ChatSession? session]) => _grant(session).read;

  ({MediaRead read, bool Function() live}) _grant(
    ChatSession? session, {
    bool inherited = false,
  }) {
    final turn = _turn;
    if (dispatchBlocked) deny();
    final owner = _owner();
    if (owner == null || session != null && !identical(owner.session, session))
      deny();
    final transport = owner.session.transport, gate = owner.session.gate;
    final retained = gate.bindReadTurn();
    var lost = false, checking = false;
    bool live() =>
        !lost &&
        _available &&
        turn == _turn &&
        retained() &&
        owner.epoch == owner.session.epoch &&
        identical(transport, owner.session.transport) &&
        identical(gate, owner.session.gate);
    bool current() {
      // Same-grant recursion revokes both frames even while an owner is
      // being observed. A nested probe of a distinct public grant has no
      // authority to revoke that grant. The private parent of a recording
      // is the only grant intentionally traversed during observation.
      if (checking) {
        lost = true;
        return false;
      }
      if (lost || !inherited && _root._observing != 0) return false;
      checking = true;
      var ok = false;
      try {
        if (!live()) return false;
        final now = _owner();
        ok = now != null && _sameOwner(now, owner) && live();
        return ok;
      } finally {
        if (!ok) lost = true;
        checking = false;
      }
    }

    if (!current()) deny();
    return (read: (owner: owner, current: current), live: live);
  }

  bool _sameOwner(MediaOwner a, MediaOwner b) =>
      identical(a.session, b.session) &&
      identical(a.stamp, b.stamp) &&
      a.epoch == b.epoch &&
      identical(a.lease, b.lease);

  bool _requester(MediaOwner owner, MediaOwner candidate) =>
      _sameOwner(owner, candidate) && _ownerTurns[candidate.utc] == _turn;

  MediaWork begin([ChatSession? session]) {
    final turn = _turn;
    if (_closed || _cancelling) deny();
    final grant = _grant(session);
    final id = Object();
    if (turn != _turn || _closed || _cancelling) deny();
    bool held() => _held(id);
    bool current() {
      if (_root._observing != 0) {
        // The private grant sees its own recursive probe before the
        // shared temporary denial. It cannot start an observation here.
        grant.read.current();
        return false;
      }
      var ok = false;
      try {
        ok = held() && grant.read.current() && held();
        return ok;
      } finally {
        if (!ok && _pending.containsKey(id) && !held()) {
          _detach(jobs: [id]);
        }
      }
    }

    final MediaWork work = (
      handle: id,
      read: (owner: grant.read.owner, current: current),
      current: current,
    );
    _pending[id] = _Allocation(work, grant.live);
    return work;
  }

  bool _sameWork(MediaWork a, MediaWork b) =>
      identical(a.handle, b.handle) &&
      identical(a.current, b.current) &&
      identical(a.read.current, b.read.current) &&
      _sameOwner(a.read.owner, b.read.owner) &&
      identical(a.read.owner.utc, b.read.owner.utc);

  bool _registered(MediaWork work) {
    final entry = _pending[work.handle];
    return entry != null && _sameWork(work, entry.work);
  }

  // References returned to a provider can identify a claim. Only the
  // canonical work can bind or publish it. Never invoke a supplied closure.
  bool _reference(MediaWork canonical, MediaWork supplied) {
    final alias = _pending[canonical.handle]?.binding?.provider;
    return _sameWork(canonical, supplied) ||
        alias != null && _sameWork(alias, supplied);
  }

  bool _held(Object handle) {
    var entry = _pending[handle];
    while (entry != null && !entry.revoked && entry.live()) {
      final parent = entry.binding?.parent;
      if (parent == null) return true;
      if (!identical(_members[parent.id]?.handle, parent.work.handle)) {
        return false;
      }
      entry = _pending[parent.work.handle];
    }
    return false;
  }

  bool pending(MediaWork work) => _registered(work) && _held(work.handle);

  bool unclaimed(MediaWork work) =>
      _registered(work) &&
      _pending[work.handle]!.binding == null &&
      !_pending[work.handle]!.adopting &&
      !_members.values.any((item) => identical(item.handle, work.handle));

  bool holds(String id, MediaWork work) {
    final item = _members[id];
    return item != null && _reference(item, work) && _held(item.handle);
  }

  bool _sameTarget(Destination a, Destination b) =>
      a.id == b.id &&
      a.version == b.version &&
      a.kinds.length == b.kinds.length &&
      a.kinds.containsAll(b.kinds);

  MediaWork bindClaim(
    MediaWork work, {
    Destination? target,
    String? parent,
    MediaWork? previous,
    bool Function()? current,
    required void Function(String?) detached,
  }) {
    if (dispatchBlocked || !unclaimed(work) || !pending(work)) deny();
    final frozen = target == null ? null : snapshot(() => freezeTarget(target));
    _Member? predecessor;
    Destination? policy = frozen;
    if (parent != null) {
      final prior = _members[parent];
      if (prior == null ||
          previous == null ||
          !_sameWork(prior, previous) ||
          !holds(parent, prior) ||
          !_sameOwner(prior.read.owner, work.read.owner))
        deny();
      predecessor = (id: parent, work: prior);
      policy = _pending[prior.handle]!.binding?.target;
      if (frozen != null && (policy == null || !_sameTarget(frozen, policy))) {
        deny();
      }
    } else if (previous != null) {
      deny();
    }
    if (!unclaimed(work) || !pending(work)) deny();
    final MediaWork provider = current == null
        ? work
        : (
            handle: work.handle,
            read: (owner: work.read.owner, current: current),
            current: current,
          );
    _pending[work.handle]!.binding = (
      target: policy,
      parent: predecessor,
      provider: provider,
      detached: detached,
    );
    return provider;
  }

  // An encoder is a dependent of the exact final edit (or original).
  // A private capture has no permanent destination. Check the whole
  // path against this room now and pin the room only to the new work.
  void bindEncoding(
    MediaWork work,
    String source,
    MediaWork previous,
    Destination target, {
    required void Function(String?) detached,
  }) {
    bool eligible() =>
        !dispatchBlocked &&
        unclaimed(work) &&
        pending(work) &&
        _registered(previous) &&
        holds(source, previous) &&
        _sameOwner(work.read.owner, previous.read.owner);
    if (!eligible()) deny();
    final policy = snapshot(() => freezeTarget(target));
    if (!eligible() ||
        !checkClaims(
          {source: previous},
          requester: work.read.owner,
          target: policy,
        ) ||
        !eligible())
      deny();
    _pending[work.handle]!.binding = (
      target: policy,
      parent: (id: source, work: previous),
      provider: work,
      detached: detached,
    );
  }

  bool owns(String id, [MediaWork? expected]) {
    final item = _members[id];
    if (item == null || expected != null && !_reference(item, expected)) {
      return false;
    }
    return ownsTogether({id: item});
  }

  // A caller may propose a room but cannot supply an owner for native
  // authorization. Only the authenticated snapshot is ever forwarded.
  bool targetCurrent(MediaOwner owner, Destination target) {
    final turn = _turn;
    final canonical = _observed;
    if (dispatchBlocked ||
        !_available ||
        canonical == null ||
        !_requester(canonical, owner) ||
        !_checkingRooms.add(target.id))
      return false;
    try {
      final frozen = _fenced(() => freezeTarget(target));
      final retained = canonical.session.gate.bindReadTurn();
      bool live() =>
          _available &&
          turn == _turn &&
          canonical.epoch == canonical.session.epoch &&
          retained() &&
          identical(_observed?.lease, canonical.lease);
      if (!live()) return false;
      bool observe() {
        var granted = false;
        try {
          granted = _fenced(
            () => _native.ownsAll(
              ticket,
              canonical,
              const <String, Object>{},
              frozen,
            ),
          );
          return granted && live();
        } finally {
          if (!granted && turn == _turn) _losePolicy(canonical, frozen);
        }
      }

      if (!observe()) return false;
      // A valid newer snapshot supersedes old snapshots of this room.
      // Re-observe after teardown, which can synchronously call the host.
      final prior = <({Destination target, bool denied})>[];
      final stale = _policyJobs(canonical, (bound) {
        if (bound.id != frozen.id || _sameTarget(bound, frozen)) return false;
        for (final result in prior) {
          if (_sameTarget(result.target, bound)) return result.denied;
        }
        // A conflicting caller-supplied target cannot itself revoke work.
        final failed =
            _denied(canonical, const <String, Object>{}, bound) != false;
        prior.add((target: bound, denied: failed));
        return failed;
      });
      if (stale.isNotEmpty) _retirePolicy(stale);
      return live() &&
          prior.every((result) => result.denied) &&
          (stale.isEmpty || observe());
    } finally {
      _checkingRooms.remove(target.id);
    }
  }

  LiveObjects get _root => _parent?._root ?? this;
  Iterable<LiveObjects> get _scopes sync* {
    yield this;
    for (final child in _children) {
      yield* child._scopes;
    }
  }

  Map<LiveObjects, List<Object>> _policyJobs(
    MediaOwner owner,
    bool Function(Destination) matches,
  ) {
    final jobs = Map<LiveObjects, List<Object>>.identity();
    for (final scope in _root._scopes.toList(growable: false)) {
      for (final entry in scope._pending.values.toList(growable: false)) {
        final pinned = entry.binding?.target;
        if (pinned != null &&
            _sameOwner(owner, entry.work.read.owner) &&
            matches(pinned)) {
          (jobs[scope] ??= <Object>[]).add(entry.work.handle);
        }
      }
    }
    return jobs;
  }

  // Recording scopes share the signed room policy. Fence all affected
  // leases before any scope can invoke a callback, even if cleanup fails.
  void _retirePolicy(
    Map<LiveObjects, List<Object>> jobs, {
    Iterable<String> names = const [],
  }) {
    for (final e in jobs.entries) {
      for (final handle in e.value) {
        e.key._pending[handle]?.revoked = true;
      }
    }
    var failed = false;
    _root._fenced(() {
      for (final scope in {this, ...jobs.keys}) {
        try {
          scope._detach(
            jobs: jobs[scope] ?? const [],
            names: identical(scope, this) ? names : const [],
          );
        } catch (_) {
          failed = true;
        }
      }
    });
    if (failed) deny();
  }

  void _losePolicy(MediaOwner owner, Destination target) {
    _retirePolicy(_policyJobs(owner, (bound) => _sameTarget(bound, target)));
  }

  bool ownsTogether(
    Map<String, MediaWork> members, {
    MediaOwner? requester,
    Destination? target,
  }) => checkClaims(members, requester: requester, target: target);

  // Expand even a public query for one edit to its entire original chain.
  // The registry supplies the policy, identities and predicates. Caller
  // input is fully checked before any native loss can affect a claim.
  bool checkClaims(
    Map<String, MediaWork> members, {
    MediaOwner? requester,
    Destination? target,
    bool Function()? linked,
    void Function(String)? lost,
    bool optionalTarget = false,
    void Function()? policyLost,
  }) {
    if (dispatchBlocked || !_available) return false;
    final proposed = target == null
        ? null
        : snapshot(() => freezeTarget(target));
    final requests = <String, MediaWork>{};
    if (!snapshot(() {
      for (final e in members.entries) {
        final id = e.key;
        final item = _members[id];
        if (item == null ||
            !_reference(item, e.value) ||
            requests.containsKey(id))
          return false;
        requests[id] = item;
      }
      return requests.isNotEmpty;
    }))
      return false;
    final owner = requests.values.first.read.owner;
    if (requester != null && !_requester(owner, requester)) return false;
    final pinned = <String, MediaWork>{};
    Destination? policy;
    for (final e in requests.entries) {
      final path = <_Member>[];
      _Member? next = (id: e.key, work: e.value);
      while (next != null && !pinned.containsKey(next.id)) {
        final member = next;
        if (!_sameOwner(owner, member.work.read.owner) ||
            !holds(member.id, member.work))
          return false;
        final binding = _pending[member.work.handle]!.binding;
        final signed = binding?.target;
        if (signed != null) {
          if (policy != null && !_sameTarget(policy, signed)) return false;
          policy = signed;
        }
        path.add(member);
        next = binding?.parent;
      }
      for (final member in path.reversed) {
        pinned[member.id] = member.work;
      }
    }
    if (policy != null &&
        (optionalTarget ||
            proposed != null && !_sameTarget(policy, proposed))) {
      return false;
    }
    if (pinned.keys.any(_checking.contains)) return false;
    _checking.addAll(pinned.keys);
    try {
      bool held() =>
          _available && pinned.entries.every((e) => holds(e.key, e.value));
      bool valid() => held() && (linked == null || _fenced(linked)) && held();
      if (!valid()) return false;
      for (final e in pinned.entries) {
        final item = e.value;
        var ok = false;
        try {
          ok =
              holds(e.key, item) &&
              item.current() &&
              holds(e.key, item) &&
              _ownsMember(e.key, item, lost: lost) &&
              item.current() &&
              holds(e.key, item);
        } finally {
          if (!ok && identical(_members[e.key]?.handle, item.handle)) {
            _detach(names: [e.key]);
            if (lost != null) _fenced(() => lost(e.key));
          }
        }
        if (!ok) return false;
      }
      if (!valid()) return false;
      final handles = Map<String, Object>.unmodifiable({
        for (final e in pinned.entries) e.key: e.value.handle,
      });
      final effectiveTarget = policy ?? proposed;
      var observed = false;
      var granted = false;
      try {
        granted = _fenced(
          () => _native.ownsAll(ticket, owner, handles, effectiveTarget),
        );
        observed = true;
        return granted && held();
      } finally {
        if (!granted) {
          _reject(
            owner,
            handles,
            effectiveTarget,
            optional: policy == null && proposed != null,
            ambiguous: !observed,
            lost: lost,
            policyLost: policyLost,
          );
        }
      }
    } finally {
      _checking.removeAll(pinned.keys);
    }
  }

  // A throwing probe cannot isolate the failure to this one object.
  // Snapshot its path before entering native code: even synchronous teardown
  // of the leaf must not hide a still-published ancestor from retirement.
  bool _ownsMember(String id, MediaWork work, {void Function(String)? lost}) {
    final path = <String, Object>{id: work.handle};
    var ancestor = _pending[work.handle]?.binding?.parent;
    while (ancestor != null) {
      path[ancestor.id] = ancestor.work.handle;
      ancestor = _pending[ancestor.work.handle]?.binding?.parent;
    }
    if (!path.keys.every(_checking.contains)) return false;
    try {
      return _fenced(
        () => _native.owns(ticket, work.handle, work.read.owner, id),
      );
    } catch (_) {
      final names = path.keys
          .where((name) => identical(_members[name]?.handle, path[name]))
          .toList(growable: false);
      _detach(names: names);
      for (final name in names) {
        if (lost != null) _fenced(() => lost(name));
      }
      rethrow;
    }
  }

  bool? _denied(
    MediaOwner owner,
    Map<String, Object> handles,
    Destination? target,
  ) {
    try {
      return !_fenced(() => _native.ownsAll(ticket, owner, handles, target));
    } catch (_) {
      return null;
    }
  }

  // A negative or throwing aggregate observation is permanent. Pure
  // native snapshots can narrow the affected set, never grant a retry.
  // A proposed destination alone does not bind a private camera capture.
  void _reject(
    MediaOwner owner,
    Map<String, Object> handles,
    Destination? target, {
    bool optional = false,
    required bool ambiguous,
    void Function(String)? lost,
    void Function()? policyLost,
  }) {
    Map<LiveObjects, List<Object>>? jobs;
    if (target != null) {
      final policy = _denied(owner, const <String, Object>{}, target);
      // A failed probe cannot establish a destination-only refusal.
      if (policy == null) ambiguous = true;
      if (policy != false) {
        jobs = _policyJobs(owner, (bound) => _sameTarget(bound, target));
      }
    }
    final affected = <String>[];
    // Preserve a private capture only when the proposed destination was
    // definitively denied and the atomic ownership-only probe succeeded.
    if (jobs == null || optional) {
      final denied = jobs == null ? true : _denied(owner, handles, null);
      if (denied == null) ambiguous = true;
      if (denied == true && !ambiguous) {
        for (final e in handles.entries) {
          final one = Map<String, Object>.unmodifiable({e.key: e.value});
          final lost = _denied(owner, one, optional ? null : target);
          if (lost == null) {
            ambiguous = true;
            break;
          }
          if (lost) affected.add(e.key);
        }
        if (affected.isEmpty) ambiguous = true;
      }
    }
    if (ambiguous) {
      affected
        ..clear()
        ..addAll(handles.keys);
    }
    final names = affected
        .where((id) => identical(_members[id]?.handle, handles[id]))
        .toList(growable: false);
    // Notifications are optional. A throwing listener cannot prevent loss.
    if (jobs == null) {
      _detach(names: names);
    } else {
      _retirePolicy(jobs, names: names);
      if (policyLost != null) _fenced(policyLost);
    }
    for (final name in names) {
      if (lost != null) _fenced(() => lost(name));
    }
  }

  void adopt(MediaWork work, Iterable<String> names) {
    final entry = _pending[work.handle];
    if (dispatchBlocked ||
        entry == null ||
        !_registered(work) ||
        entry.adopting ||
        _members.values.any((m) => identical(m.handle, work.handle))) {
      deny();
    }
    entry.adopting = true;
    var kept = false;
    try {
      final ids = snapshot(() => List<String>.unmodifiable(names));
      bool live() => pending(work) && !ids.any(_issued.contains);
      if (ids.isEmpty ||
          ids.toSet().length != ids.length ||
          !ids.every(mediaId) ||
          !live())
        deny();
      final parent = entry.binding?.parent;
      if (parent != null && !owns(parent.id, parent.work)) deny();
      if (!live()) deny();
      final all = <String, Object>{};
      var prior = parent;
      while (prior != null) {
        all[prior.id] = prior.work.handle;
        prior = _pending[prior.work.handle]?.binding?.parent;
      }
      for (final id in ids) {
        all[id] = work.handle;
      }
      final handles = Map<String, Object>.unmodifiable(all);
      final target = entry.binding?.target;
      if (handles.keys.any(_checking.contains)) deny();
      _checking.addAll(handles.keys);
      var granted = false;
      var observed = false;
      try {
        if (!live() || !work.current()) deny();
        for (final id in ids) {
          if (!live() || !_ownsMember(id, work) || !work.current()) deny();
        }
        if (!live()) deny();
        try {
          granted = _fenced(
            () => _native.ownsAll(ticket, work.read.owner, handles, target),
          );
          observed = true;
        } finally {
          if (!granted) {
            _reject(work.read.owner, handles, target, ambiguous: !observed);
          }
        }
      } finally {
        _checking.removeAll(handles.keys);
      }
      if (!granted || !live()) deny();
      _issued.addAll(ids);
      for (final id in ids) {
        _members[id] = work;
      }
      kept = true;
    } finally {
      entry.adopting = false;
      if (!kept) abort(work);
    }
  }

  // Remove the entire dependency closure before notifying any listener or
  // entering native teardown. One lost sibling is discarded by name. Only
  // an empty batch is aborted. Pending child edits have no name yet.
  void _detach({
    Iterable<String> names = const [],
    Iterable<Object> jobs = const [],
  }) {
    final removed = names.where(_members.containsKey).toSet();
    final aborted = Set<Object>.identity()
      ..addAll(jobs.where(_pending.containsKey));
    if (removed.isEmpty && aborted.isEmpty) return;
    var changed = true;
    while (changed) {
      changed = false;
      for (final e in _members.entries) {
        if (aborted.contains(e.value.handle) && removed.add(e.key)) {
          changed = true;
        }
      }
      for (final e in _pending.entries) {
        final parent = e.value.binding?.parent;
        if (parent != null && removed.contains(parent.id) && aborted.add(e.key))
          changed = true;
      }
    }

    final detached = <String, _Allocation>{};
    for (final name in removed) {
      final work = _members.remove(name)!;
      detached[name] = _pending[work.handle]!;
    }
    final survivors = Set<Object>.identity()
      ..addAll(_members.values.map((w) => w.handle));
    for (final entry in detached.values) {
      if (!survivors.contains(entry.work.handle)) {
        aborted.add(entry.work.handle);
      }
    }
    final retired = [for (final handle in aborted) _pending.remove(handle)!];
    if (aborted.isNotEmpty) {
      for (final watch in _root._deadlines.toList(growable: false)) {
        if (identical(watch._scope, this) && aborted.contains(watch._handle)) watch.dispose();
      }
    }
    var failed = false;
    void attempt(void Function() action) {
      try {
        action();
      } catch (_) {
        failed = true;
      }
    }

    _fenced(() {
      for (final e in detached.entries) {
        attempt(() => e.value.binding?.detached(e.key));
      }
      for (final entry in retired) {
        attempt(() => entry.binding?.detached(null));
      }
      for (final e in detached.entries) {
        final handle = e.value.work.handle;
        if (!aborted.contains(handle) && _pending.containsKey(handle)) {
          attempt(() => _native.discard(ticket, handle, e.key));
        }
      }
      for (final handle in aborted) {
        attempt(() => _native.abort(ticket, handle));
      }
    });
    if (failed) deny();
  }

  // Picker cancellation and explicit release use the same atomic path as
  // native revocation. Ignore foreign records, even with matching names.
  void releaseClaims(Map<String, MediaWork> names, Iterable<MediaWork> jobs) {
    final requested = _fenced(() => Map<String, MediaWork>.of(names));
    final pending = _fenced(() => List<MediaWork>.of(jobs));
    final verified = <String>[];
    for (final e in requested.entries) {
      final item = _members[e.key];
      if (item != null && _sameWork(item, e.value)) verified.add(e.key);
    }
    _detach(
      names: verified,
      jobs: pending.where(_registered).map((w) => w.handle),
    );
  }

  void abort(MediaWork work) {
    final item = _pending[work.handle]?.work;
    if (item != null && _reference(item, work)) _detach(jobs: [item.handle]);
  }

  void release(String id, [MediaWork? expected]) {
    final item = _members[id];
    if (item == null || expected != null && !_reference(item, expected)) return;
    _detach(names: [id]);
  }

  void cancel() {
    if (_cancelling) return;
    _cancelling = true;
    ++_turn;
    _observed = null;
    var failed = false;
    try {
      try {
        _detach(jobs: _pending.keys.toList(growable: false));
      } catch (_) {
        failed = true;
      }
      for (final child in _children.toList(growable: false)) {
        try {
          child.close();
        } catch (_) {
          failed = true;
        }
      }
      if (failed) deny();
    } finally {
      _cancelling = false;
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _issued.clear();
    try {
      cancel();
    } finally {
      final parent = _parent;
      if (parent != null) {
        parent._children.remove(this);
      } else {
        _fenced(() => _native.retire(ticket));
      }
    }
  }
}
