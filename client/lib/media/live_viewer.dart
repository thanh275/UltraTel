import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/widgets.dart' show Widget;

import '../chat/session.dart' show ChatSession;
import 'decode_proof.dart';
import 'live_objects.dart';
import 'scoped_viewer.dart';
import 'viewer.dart';

typedef DecodeRequest = ({
  Object token,
  ViewAccess access,
  MediaRead read,
  List<String> parents,
  Child? child,
  int entries,
  int limit,
});
typedef DecodeResult = ({
  Object token,
  ViewAccess access,
  String handle,
  String name,
  Format format,
  List<Child> children,
  int outputBytes,
  int ciphertextBytes,
  bool authenticated,
  bool complete,
  bool memoryOnly,
  bool readOnly,
  bool inertContent,
  bool networkBlocked,
});

/// Authorize using the independently recorded read permit, current session
/// and complete lineage. push synchronously consumes the borrowed ciphertext
/// before returning. Decoding is isolated, non-executing and without network
/// access. No playback, persistent file or visible frame before authenticated
/// finalization. Share only on an explicit grant. wipe fences late results.
typedef ViewerPrimitives = ({
  bool Function(Object, MediaOwner, ViewAccess, List<String>) allowed,
  bool Function(Object, DecodeRequest) begin,
  int Function(Object, Object, int, Uint8List) push,
  Future<DecodeResult> Function(Object, DecodeRequest) finish,
  bool Function(Object, Object, Player, double) control,
  Future<bool> Function(Object, Object, bool Function()) share,
  Widget? Function(Object, Object, bool Function()) render,
  Duration? Function(Object, Object) duration,
  void Function(Object, Object) wipe,
});

final class _Opening {
  _Opening(this.request, this.work);
  // Only the root owns this allocation. Descendants borrow its exact read.
  final MediaWork? work;
  final DecodeRequest request;
  final input = ViewerInput();
  final stop = ViewerStop();
  void Function()? detach;
  FileView? view;
  DecodeProof? prepared;
  ViewerStop? sharing;
  bool begun = false;
}

final class LiveViewer implements StagedViewerDevice {
  LiveViewer(this.objects, this._native);
  final LiveObjects objects;
  final ViewerPrimitives _native;
  Object get _ticket => objects.ticket;
  final _used = Expando<bool>();
  final _stack = <_Opening>[];
  bool _closed = false,
      _reading = false,
      _wiping = false,
      _calling = false,
      _attaching = false;
  Object? _starting;
  int _turn = 0, _bytes = 0, _entries = 0;

  bool get _blocked =>
      _closed || _wiping || _reading || _calling || objects.dispatchBlocked;
  T _call<T>(T Function() body, {bool input = false}) {
    if (_blocked || _attaching && !input) objects.deny();
    _calling = true;
    try {
      return body();
    } finally {
      _calling = false;
    }
  }

  List<String> get _lineage => List<String>.unmodifiable([
    for (final slot in _stack)
      if (slot.view != null) slot.view!.handle,
  ]);

  List<String> _path(List<String> source) {
    final n = source.length;
    if (n < 0 || n > Viewer.maxDepth + 1) objects.deny();
    final result = List<String>.unmodifiable([
      for (var i = 0; i < n; i++) source[i],
    ]);
    if (source.length != n) objects.deny();
    return result;
  }

  bool _matches(ViewAccess a, List<String> names, int turn) {
    if (_closed ||
        _wiping ||
        turn != _turn ||
        a.revoked ||
        turn != _turn ||
        !mediaId(a.reference) ||
        !mediaId(a.room) ||
        a.epoch <= 0 ||
        a.epoch > 9007199254740991)
      return false;
    var index = 0;
    for (final slot in _stack) {
      if (!identical(slot.request.access, a)) return false;
      final view = slot.view;
      if (view != null &&
          (index == names.length || names[index++] != view.handle))
        return false;
    }
    return index == names.length;
  }

  bool _allowed(ViewAccess access, List<String> names) {
    if (_closed || _reading || _wiping || objects.dispatchBlocked) return false;
    _reading = true;
    final turn = _turn;
    try {
      final path = _path(names);
      if (!_matches(access, path, turn)) return false;
      final read = _stack.isEmpty ? objects.read() : _stack.first.request.read;
      return read.current() &&
          _matches(access, path, turn) &&
          _native.allowed(_ticket, read.owner, access, path) &&
          turn == _turn &&
          read.current() &&
          _matches(access, path, turn);
    } catch (_) {
      return false;
    } finally {
      _reading = false;
    }
  }

  @override
  bool allows(ViewAccess access, List<String> lineage) {
    if (_attaching || _blocked) return false;
    final slot = _stack.lastOrNull;
    if (slot == null) return _allowed(access, lineage);
    if (!identical(slot.request.access, access)) return false;
    return _call(() => _linked(slot, lineage));
  }

  bool _linked(_Opening slot, List<String> lineage) {
    final turn = _turn;
    var matches = false;
    try {
      matches = _matches(
        slot.request.access,
        objects.snapshot(() => _path(lineage)),
        turn,
      );
    } catch (_) {
      matches = false;
    }
    return _exposable(slot, slot.request.read, turn) && matches;
  }

  bool _current(_Opening slot) =>
      identical(_stack.lastOrNull, slot) &&
      _allowed(slot.request.access, _lineage) &&
      identical(_stack.lastOrNull, slot);

  _Opening _start(
    ViewAccess a,
    Object token,
    List<String> parents,
    Child? child,
    int entries,
    int limit,
  ) => _call(() {
    if (_attaching || _starting != null || _used[token] == true) objects.deny();
    // Take this exact identity before touching a potentially reentrant
    // lineage, read grant or revocation getter. A cut here must stick.
    _used[token] = true;
    _starting = token;
    final turn = _turn;
    MediaWork? provisional;
    _Opening? admitted;
    try {
      final path = objects.snapshot(() => _path(parents));
      if (!_matches(a, path, turn) ||
          !identical(_starting, token) ||
          entries != Viewer.maxEntries - _entries ||
          entries < 0 ||
          _stack.length > Viewer.maxDepth ||
          (child == null) != _stack.isEmpty ||
          child != null &&
              (_stack.last.sharing != null ||
                  _stack.last.view?.format != Format.archive ||
                  !_stack.last.view!.children.any((c) => identical(c, child)) ||
                  !child.regular ||
                  !child.verified ||
                  child.bytes != limit ||
                  Viewer.format(child.name) == Format.metadata ||
                  limit < 1 ||
                  limit > Viewer.maxOutput - _bytes) ||
          child == null && limit != Viewer.maxOutput)
        objects.deny();
      if (_stack.isEmpty) provisional = objects.begin();
      final read = provisional?.read ?? _stack.first.request.read;
      if (!identical(_starting, token) || !_matches(a, path, turn))
        objects.deny();
      final DecodeRequest request = (
        token: token,
        access: a,
        read: read,
        parents: path,
        child: child,
        entries: entries,
        limit: limit,
      );
      final work = provisional;
      final slot = _Opening(request, work);
      _stack.add(slot);
      admitted = slot;
      provisional = null;
      _starting = null;
      // Losing the ticket during an unrelated picker read also cancels a
      // silent stream, a pending native result and audio-only playback.
      if (work != null) {
        objects.bindClaim(work, detached: (_) => _retireRoot(slot));
        if (!identical(_stack.lastOrNull, slot)) objects.deny();
      }
      final detach = a.onCut(() => wipe(token));
      if (!identical(_stack.lastOrNull, slot)) {
        detach();
        objects.deny();
      }
      slot.detach = detach;
      if (!_current(slot)) objects.deny();
      slot.begun = true;
      if (!_native.begin(_ticket, request) || !_current(slot)) objects.deny();
      return slot;
    } catch (_) {
      // A dispatch failure after admission loses this lineage, just as
      // a failed finish does. A malformed request has no such ownership.
      if (admitted != null && identical(_stack.lastOrNull, admitted)) {
        _retireRoot(_stack.first);
      }
      wipe(token);
      objects.deny();
    } finally {
      _starting = null;
      if (provisional != null) objects.abort(provisional);
    }
  });

  // Check both sides of the synchronous dispatch. Waiting for a reply
  // first can strand a decoder if that same call withdrew its permit.
  Future<T> _handoff<T>(
    _Opening slot,
    ViewerStop stop,
    Future<T> Function() send,
  ) => _call(() {
    final turn = _turn, read = slot.request.read;
    if (!_exposable(slot, read, turn)) objects.deny();
    final pending = stop.wait(send());
    var kept = false;
    try {
      if (!_exposable(slot, read, turn)) objects.deny();
      kept = true;
      return pending;
    } finally {
      if (!kept) pending.ignore();
    }
  });

  Future<DecodeProof> _finish(_Opening slot, int total) async {
    final r = slot.request;
    final result = await _handoff(
      slot,
      slot.stop,
      () => _native.finish(_ticket, r),
    );
    return _call(() {
      if (!_current(slot) ||
          !identical(r.token, result.token) ||
          !identical(r.access, result.access) ||
          result.ciphertextBytes != total ||
          r.child != null && result.format == Format.metadata ||
          !mediaId(result.handle) ||
          r.parents.contains(result.handle) ||
          result.handle == r.access.reference)
        objects.deny();
      final children = objects.snapshot(() {
        final count = result.children.length;
        if (count < 0 || count > r.entries) objects.deny();
        final copy = List<Child>.unmodifiable([
          for (var i = 0; i < count; i++) result.children[i],
        ]);
        if (count != result.children.length) objects.deny();
        return copy;
      });
      if (!_current(slot)) objects.deny();
      final proof = DecodeProof(
        access: result.access,
        token: result.token,
        view: FileView(result.handle, result.name, result.format, children),
        outputBytes: result.outputBytes,
        authenticated: result.authenticated,
        complete: result.complete,
        memoryOnly: result.memoryOnly,
        readOnly: result.readOnly,
        inertContent: result.inertContent,
        networkBlocked: result.networkBlocked,
      );
      checkDecode(
        proof,
        r.access,
        r.token,
        entries: r.entries,
        limit: r.limit,
        expected: r.child,
      );
      if (!_current(slot)) objects.deny();
      // The independent chain must accept the same proof against its parent
      // lineage first. A staged leaf has no rendering or playback rights.
      slot.prepared = proof;
      return proof;
    });
  }

  @override
  void adopt(Object token, DecodeProof proof) => _call(() {
    final slot = _stack.lastOrNull;
    if (slot == null ||
        slot.view != null ||
        !identical(proof, slot.prepared) ||
        !identical(slot.request.token, token) ||
        !identical(proof.token, token) ||
        !identical(slot.request.access, proof.access))
      objects.deny();
    slot.prepared = null;
    try {
      if (!_current(slot)) objects.deny();
      slot.view = proof.view;
      _entries += proof.view.children.length;
      if (slot.request.child != null) _bytes += proof.outputBytes;
      if (!_current(slot)) objects.deny();
    } catch (_) {
      wipe(token);
      objects.deny();
    }
  });

  DecodeProof _ready(_Opening slot, DecodeProof proof) {
    if (!identical(slot.prepared, proof) ||
        !_current(slot) ||
        !identical(slot.prepared, proof))
      objects.deny();
    return proof;
  }

  @override
  Future<DecodeProof> root(
    Stream<Uint8List> ciphertext,
    ViewAccess access,
    Object token,
    int entries,
    int limit,
  ) async {
    final slot = _start(access, token, const [], null, entries, limit);
    final consumed = Completer<int>();
    final turn = _turn;
    var total = 0, short = false;
    try {
      _attaching = true;
      try {
        slot.input.listen(
          ciphertext,
          (bytes) => _call(() {
            if (short ||
                bytes.isEmpty ||
                bytes.length > SealedBlock.size ||
                total + bytes.length > 9007199254740991 ||
                !_current(slot))
              objects.deny();
            final n = _native.push(_ticket, token, total, bytes);
            if (n != bytes.length || !_current(slot)) objects.deny();
            total += n;
            short = n < SealedBlock.size;
          }, input: true),
          () => consumed.complete(total),
          () {
            // Cancellation can fail in the physical provider. wipe closes
            // the device and releases this waiter before reporting failure.
            try {
              wipe(token);
            } catch (_) {
              slot.stop.stop();
            }
          },
        );
      } finally {
        _attaching = false;
      }
      // A synchronous listener can withdraw the grant without ever
      // producing the first block or a completion notification.
      if (!_exposable(slot, slot.request.read, turn)) objects.deny();
      final length = await slot.stop.wait(consumed.future);
      if (length == 0) objects.deny();
      return _ready(slot, await _finish(slot, length));
    } catch (_) {
      wipe(token);
      objects.deny();
    }
  }

  @override
  Future<DecodeProof> child(
    ViewAccess access,
    Object token,
    List<String> lineage,
    Child child,
    int entries,
    int limit,
  ) async {
    final slot = _start(access, token, lineage, child, entries, limit);
    try {
      return _ready(slot, await _finish(slot, 0));
    } catch (_) {
      // An admitted child shares the entire grant. A late error after
      // replacement must not touch the current root.
      if (identical(_stack.lastOrNull, slot)) _retireRoot(_stack.first);
      wipe(token);
      objects.deny();
    }
  }

  _Opening _leaf(ViewAccess a, List<String> lineage) {
    final slot = _stack.lastOrNull;
    if (slot == null ||
        slot.view == null ||
        slot.sharing != null ||
        !identical(slot.request.access, a))
      objects.deny();
    if (!_exposable(slot, slot.request.read, _turn) || !_linked(slot, lineage))
      objects.deny();
    return slot;
  }

  // A stale closure for a former leaf must not revoke a replacement.
  // Once the current read fails, visibility alone cannot stop the decoder.
  void _lose(_Opening slot, int turn) {
    if (turn != _turn || !identical(_stack.lastOrNull, slot)) return;
    // Every ancestor belongs to this access. Capture the old root
    // before callbacks so an unrelated replacement can never be erased.
    _retireRoot(_stack.first);
  }

  void _retireRoot(_Opening root) {
    if (!identical(_stack.firstOrNull, root)) return;
    try {
      root.request.access.revoke();
    } finally {
      wipe(root.request.token);
    }
  }

  bool _exposable(_Opening slot, MediaRead read, int turn) {
    bool live = false;
    try {
      return live =
          turn == _turn &&
          identical(_stack.lastOrNull, slot) &&
          read.current() &&
          _current(slot) &&
          turn == _turn &&
          read.current() &&
          turn == _turn &&
          identical(_stack.lastOrNull, slot);
    } catch (_) {
      return false;
    } finally {
      if (!live) _lose(slot, turn);
    }
  }

  _Opening? _display(FileView view, MediaRead read) {
    final slot = _stack.lastOrNull, actual = slot?.view;
    if (slot == null ||
        actual == null ||
        actual.handle != view.handle ||
        actual.name != view.name ||
        actual.format != view.format)
      return null;
    final owner = slot.request.read.owner;
    if (!identical(read.owner.stamp, owner.stamp) ||
        !identical(read.owner.session, owner.session) ||
        !identical(read.owner.lease, owner.lease) ||
        read.owner.epoch != owner.epoch)
      return null;
    final turn = _turn;
    // A replacement FileView may wrap an arbitrary List implementation.
    // Its getters can throw, revoke or call back, even on mismatches.
    var matches = false;
    try {
      matches = objects.snapshot(() {
        final count = actual.children.length;
        if (view.children.length != count) return false;
        for (var i = 0; i < count; i++) {
          if (!identical(view.children[i], actual.children[i])) return false;
        }
        return view.children.length == count;
      });
    } catch (_) {
      matches = false;
    }
    return _exposable(slot, read, turn) && matches ? slot : null;
  }

  // _exposable checks the original read, current session and native
  // authority. That retained read is stronger than a fresh read after a
  // cut, which might be for a new owner and cannot revive this decoder.
  MediaRead? _retained(ChatSession session) {
    // A different synchronous probe only fences this nested call.
    // Actual loss arrives via the root claim, even while fenced.
    if (_blocked || _attaching) return null;
    final slot = _stack.lastOrNull;
    if (slot == null) return null;
    final read = slot.request.read, turn = _turn;
    if (!_call(() => _exposable(slot, read, turn))) return null;
    return slot.view != null && identical(read.owner.session, session)
        ? read
        : null;
  }

  Widget? render(ChatSession session, FileView view) {
    final read = _retained(session);
    if (read == null) return null;
    return _call(() {
      final slot = _display(view, read);
      if (slot == null) return null;
      final turn = _turn;
      var live = true, kept = false, checking = false, authorizedAudio = false;
      bool visible() {
        if (!live || checking || _reading || objects.dispatchBlocked)
          return false;
        checking = true;
        var valid = false;
        try {
          return valid = _exposable(slot, read, turn);
        } finally {
          live = valid;
          checking = false;
        }
      }

      try {
        final widget = _native.render(_ticket, slot.request.token, visible);
        final visibleNow = visible();
        authorizedAudio =
            visibleNow && widget == null && view.format == Format.audio;
        kept = visibleNow && widget != null;
        return kept ? widget : null;
      } finally {
        live = kept;
        if (!kept && !authorizedAudio) _lose(slot, turn);
      }
    });
  }

  Duration? duration(ChatSession session, FileView view) {
    final read = _retained(session);
    if (read == null) return null;
    return _call(() {
      final slot = _display(view, read);
      if (slot == null ||
          !const {Format.audio, Format.video}.contains(view.format))
        return null;
      final turn = _turn;
      Duration? duration;
      try {
        duration = _native.duration(_ticket, slot.request.token);
      } catch (_) {
        _lose(slot, turn);
        return null;
      }
      if (!_exposable(slot, read, turn)) return null;
      if (duration != null && duration.isNegative) {
        _lose(slot, turn);
        return null;
      }
      return duration;
    });
  }

  @override
  void play(
    ViewAccess access,
    List<String> lineage,
    Player action,
    double amount,
  ) => _call(() {
    final slot = _leaf(access, lineage);
    if (!const {Format.audio, Format.video}.contains(slot.view!.format) ||
        !amount.isFinite ||
        action == Player.close ||
        action == Player.next ||
        action == Player.speed &&
            !const [0.5, 1.0, 1.5, 2.0].contains(amount) ||
        action == Player.seek && amount < 0 ||
        action == Player.zoom && amount <= 0 ||
        action == Player.back10 && amount != -10 ||
        action == Player.ahead10 && amount != 10)
      objects.deny();
    final turn = _turn;
    bool confirmed = false;
    try {
      confirmed =
          _native.control(_ticket, slot.request.token, action, amount) &&
          _exposable(slot, slot.request.read, turn);
      if (!confirmed) objects.deny();
    } finally {
      if (!confirmed) _lose(slot, turn);
    }
  });

  @override
  Future<void> exportToApp(ViewAccess access, List<String> lineage) async {
    final slot = _call(() => _leaf(access, lineage));
    final stop = ViewerStop(), turn = _turn;
    var accepted = false;
    slot.sharing = stop;
    bool live() {
      if (!identical(slot.sharing, stop) || _reading || objects.dispatchBlocked)
        return false;
      return _exposable(slot, slot.request.read, turn) &&
          identical(slot.sharing, stop);
    }

    try {
      final result = await _handoff(
        slot,
        stop,
        () => _native.share(_ticket, slot.request.token, live),
      );
      accepted = result && live();
      if (!accepted) objects.deny();
    } finally {
      if (identical(slot.sharing, stop)) slot.sharing = null;
      if (!accepted) _lose(slot, turn);
    }
  }

  @override
  void wipe(Object token) {
    if (identical(_starting, token)) {
      _starting = null;
      ++_turn;
    }
    final first = _stack.indexWhere(
      (slot) => identical(slot.request.token, token),
    );
    if (first < 0) return;
    ++_turn;
    final retiring = _stack.sublist(first).reversed.toList(growable: false);
    _stack.removeRange(first, _stack.length);
    if (_stack.isEmpty) {
      _bytes = 0;
      _entries = 0;
    }
    final old = _wiping;
    _wiping = true;
    var failed = false;
    try {
      for (final slot in retiring) {
        slot.prepared = null;
        slot.view = null;
        slot.stop.stop();
        slot.sharing?.stop();
        slot.sharing = null;
        slot.input.stop();
        try {
          slot.detach?.call();
        } catch (_) {
          failed = true;
        }
        slot.detach = null;
        try {
          if (slot.begun) _native.wipe(_ticket, slot.request.token);
        } catch (_) {
          failed = true;
        }
        final work = slot.work;
        if (work != null) {
          try {
            objects.abort(work);
          } catch (_) {
            failed = true;
          }
        }
      }
    } finally {
      _wiping = old;
    }
    if (failed) {
      close();
      objects.deny();
    }
  }

  void close() {
    _closed = true;
    ++_turn;
    _starting = null;
    if (_stack.isNotEmpty) wipe(_stack.first.request.token);
  }
}
