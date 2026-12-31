import '../chat/session.dart';
import 'controller.dart';
import 'dart:async';
import 'dart:typed_data';

// @F1c F1d H2b
enum Format {
  photo,
  video,
  audio,
  pdf,
  word,
  sheet,
  slides,
  text,
  archive,
  metadata,
}

enum Player {
  play,
  pause,
  fullscreen,
  landscape,
  seek,
  back10,
  ahead10,
  speed,
  mute,
  zoom,
  next,
  close,
}

enum ItemAction { open, forward, share, remove, source }

final class Child {
  final String id, name;
  final int bytes;
  final bool regular, verified;
  const Child(this.id, this.name, this.bytes, this.regular, this.verified);
}

final class FileView {
  final String handle, name;
  final Format format;
  final List<Child> children;
  const FileView(this.handle, this.name, this.format, this.children);
}

// ST returns bounded ciphertext only. The decoder authenticates before
// publishing any frame. The byte slice is borrowed only until the next pull.
final class SealedBlock {
  static const size = 192 * 1024;
  final int offset, total;
  final Uint8List bytes;
  SealedBlock(this.offset, this.total, this.bytes);
  bool _cleared = false;
  void clear() {
    if (_cleared) return;
    _cleared = true;
    bytes.fillRange(0, bytes.length, 0);
  }
}

// One capability per open, including every derived handle. The adapter must
// invalidate this capability synchronously before exposing a revocation.
final class ViewAccess {
  final String room, reference;
  final int epoch;
  void Function()? _onLoss;
  final bool Function() _retained;
  ViewAccess._(this.room, this.reference, this.epoch, this._retained, this._onLoss);
  DateTime? _deadline;
  Timer? _alarm;
  SealedBlock? _borrowed;
  final _aborts = <void Function()>{};
  bool get revoked {
    final end = _deadline;
    return _onLoss == null || !_retained() || _onLoss == null ||
        end != null && !DateTime.now().toUtc().isBefore(end);
  }
  bool _arm(String deadline) {
    final end = DateTime.tryParse(deadline);
    if (end == null || !end.isUtc || _deadline != null || revoked) return false;
    final left = end.difference(DateTime.now().toUtc());
    if (left <= Duration.zero) return false;
    _deadline = end;
    const cap = Duration(minutes: 5);
    _alarm = Timer(left < cap ? left : cap, revoke);
    return !revoked;
  }
  void Function() onCut(void Function() stop) {
    if (revoked) { stop(); return () {}; }
    _aborts.add(stop);
    return () { _aborts.remove(stop); };
  }
  void revoke() {
    final notify = _onLoss;
    _onLoss = null;
    _alarm?.cancel();
    _alarm = null;
    _borrowed?.clear();
    _borrowed = null;
    final aborts = _aborts.toList(growable: false);
    _aborts.clear();
    try { notify?.call(); } finally {
      for (final stop in aborts) { try { stop(); } catch (_) {} }
    }
  }
}

abstract interface class MemoryViewer {
  // Enforce streaming authenticated blocks, independent output ceilings, read-only local decoding and no active content/network subresources.
  Future<FileView> stream(
    Stream<Uint8List> ciphertext, {
    required ViewAccess access,
    required bool autoplay,
    required int entries,
    required int limit,
  });
  Future<FileView> extract(
    String handle,
    String id, {
    required ViewAccess access,
    required int limit,
    required int entries,
  });
  // Atomically check the bound permit, session, expiry and complete lineage.
  // Recheck before each block, decode, playback and explicit export. Revoking
  // an ancestor stops all descendants, even after asynchronous handoff.
  bool allows(ViewAccess access, List<String> lineage);
  void play(ViewAccess access, String handle, Player action, double amount);
  Future<void> exportToApp(ViewAccess access, String handle);
  void discard(ViewAccess access, String handle);
  void stopAndWipe();
}

final class Viewer {
  static const maxEntries = 512, maxOutput = 134217728, maxDepth = 3;
  final ChatSession session;
  final MemoryViewer port;
  int _token = 0, _bytes = 0, _depth = 0, _entries = 0;
  FileView? _current;
  ViewAccess? _access;
  List<String> _lineage = const [];
  bool _closing = false, _disposed = false, _checking = false;
  Object? _extracting;
  void Function()? _onClose;
  Object? _opener;
  Viewer(this.session, this.port) {
    session.attach(close);
  }
  static Format format(String name) {
    if (!name.contains('.')) return Format.metadata;
    return switch (name.split('.').last.toLowerCase()) {
      'jpg' || 'jpeg' || 'png' || 'gif' || 'webp' || 'heic' => Format.photo,
      'mp4' || 'mov' || 'webm' || 'mkv' => Format.video,
      'mp3' || 'wav' || 'aac' || 'm4a' || 'ogg' => Format.audio,
      'pdf' => Format.pdf,
      'doc' || 'docx' => Format.word,
      'xls' || 'xlsx' || 'csv' => Format.sheet,
      'ppt' || 'pptx' => Format.slides,
      'txt' || 'md' || 'markdown' || 'json' => Format.text,
      'zip' || 'rar' || '7z' => Format.archive,
      _ => Format.metadata,
    };
  }

  bool _same(int t, int epoch) => !_closing && !_disposed &&
      _token == t && session.epoch == epoch;
  bool _valid(int t, int epoch) => _same(t, epoch) && session.open && _same(t, epoch);

  bool _allows(ViewAccess a, List<String> chain, int t, int epoch) {
    if (_checking || !identical(_access, a)) return false;
    if (a.revoked) {
      a.revoke();
      return false;
    }
    _checking = true;
    var granted = false;
    try {
      granted = _valid(t, epoch) && !a.revoked && port.allows(a, chain) && !a.revoked;
    } catch (_) {
      granted = false;
    } finally {
      _checking = false;
      if (!granted && identical(_access, a)) a.revoke();
    }
    return granted && !a.revoked && identical(_access, a) && _same(t, epoch);
  }

  // An invalidation requests a fresh joint check, not access to an object.
  // An absent room cannot scope the check. Message IDs are not references.
  void Function()? captureCheck(Set<String> rooms) {
    final a = _access, t = _token, epoch = session.epoch;
    if (a == null || (!rooms.contains('') && !rooms.contains(a.room))) {
      return null;
    }
    return () {
      if (!_same(t, epoch) || !identical(_access, a)) return;
      // No committed chain while waiting for the permit or root stream.
      if (_current == null || !_allows(a, _lineage, t, epoch)) a.revoke();
    };
  }

  bool permits(FileView file) {
    final a = _access;
    return a != null && identical(file, _current) &&
        _allows(a, _lineage, _token, session.epoch) && identical(file, _current);
  }

  FileView? _accept(FileView v, ViewAccess a, int t, int epoch,
      {FileView? parent, Child? expected}) {
    var installed = false;
    try {
      if (!_same(t, epoch) || a.revoked || !identical(parent, _current) ||
          v.handle.isEmpty || _lineage.contains(v.handle) ||
          expected != null && (expected.name != v.name || v.format == Format.metadata) ||
          v.format != format(v.name) && v.format != Format.metadata) return null;
      final remaining = maxEntries - _entries;
      if (v.children.length > remaining) return null;
      final children = List<Child>.unmodifiable(v.children.take(remaining + 1));
      if (children.length > remaining || children.any((c) => c.id.isEmpty) ||
          children.map((e) => e.id).toSet().length != children.length ||
          children.isNotEmpty && v.format != Format.archive) return null;
      final next = FileView(v.handle, v.name, v.format, children);
      final chain = List<String>.unmodifiable([..._lineage, next.handle]);
      // No port or session callback between the joint decision and commit.
      if (!_allows(a, chain, t, epoch) || !identical(_current, parent)) return null;
      _entries += children.length;
      if (parent != null) _depth++;
      _lineage = chain;
      _current = next;
      installed = true;
      return next;
    } finally {
      // Never discard an ancestor or a handle belonging to another opening.
      if (!installed && v.handle.isNotEmpty &&
          (!identical(a, _access) || !_lineage.contains(v.handle))) {
        port.discard(a, v.handle);
      }
    }
  }

  Future<FileView?> open(
    String room,
    String reference,
    int epoch, {
    required bool tapped,
    Object? opener,
    void Function()? onClose,
  }) async {
    final retained = session.gate.bindReadTurn();
    final previous = _token, owner = session.epoch;
    if (!tapped || room.isEmpty || reference.isEmpty || epoch <= 0 ||
        _checking || !_valid(previous, owner) || !retained()) return null;
    close();
    final t = previous + 1;
    if (!_valid(t, owner) || !retained()) return null;
    late final ViewAccess a;
    a = ViewAccess._(room, reference, epoch, retained, () {
      if (identical(_access, a)) close();
    });
    _access = a;
    _opener = opener;
    _onClose = onClose;
    try {
      final p = await session.withSession<Permit>((stamp) {
        if (!stamp.valid || !_same(t, owner) || !retained()) throw StateError('stale view');
        return session.transport.request<Permit>(stamp, 'readObject',
            Map<String, Object>.unmodifiable({
              'room': room, 'reference': reference, 'epoch': epoch, '_access': a,
            }), null);
      });
      if (p == null || p.permit.isEmpty || p.deadline.isEmpty ||
          !_valid(t, owner) || !retained() || a.revoked || !identical(a, _access)) return null;
      if (!a._arm(p.deadline) || !_same(t, owner)) return null;
      final v = await port.stream(_blocks(a, p, t, owner), access: a, autoplay: false,
          entries: maxEntries, limit: maxOutput);
      return _accept(v, a, t, owner);
    } finally {
      if (_current == null && identical(_access, a)) a.revoke();
    }
  }

  Stream<Uint8List> _blocks(ViewAccess a, Permit p, int turn, int owner) async* {
    bool current() => identical(a, _access) && _valid(turn, owner) && !a.revoked &&
        identical(a, _access) && _same(turn, owner);
    var offset = 0;
    int? total;
    try {
      while (total == null || offset < total) {
        if (!current()) throw StateError('expired lease');
        final part = await session.withSession<SealedBlock>((stamp) {
          if (!stamp.valid || !current()) throw StateError('stale read');
          return session.transport.request<SealedBlock>(stamp, 'readSealedBlock', {
            'room': a.room, 'reference': a.reference, 'epoch': a.epoch,
            'offset': offset, 'permit': p.permit, '_access': a,
          }, null);
        }, discard: (v) => v.clear());
        if (part == null) throw StateError('missing block');
        try {
          total ??= part.total;
          if (part.total != total || part.offset != offset || part.bytes.isEmpty ||
              part.bytes.length > SealedBlock.size || offset + part.bytes.length > total ||
              part.bytes.length < SealedBlock.size && offset + part.bytes.length != total ||
              !current()) throw StateError('unconfirmed range');
          a._borrowed = part;
          offset += part.bytes.length;
          yield part.bytes;
        } finally {
          part.clear();
          if (identical(a._borrowed, part)) a._borrowed = null;
        }
      }
    } catch (_) {
      a.revoke();
      rethrow;
    }
  }

  Future<FileView?> child(String id) async {
    final current = _current, a = _access, t = _token, owner = session.epoch;
    if (a == null || current == null || _extracting != null ||
        current.format != Format.archive || id.isEmpty ||
        _depth >= maxDepth || !permits(current)) return null;
    final matches = current.children.where((x) => x.id == id);
    if (matches.length != 1) return null;
    final x = matches.single;
    final path = x.name.replaceAll('\\', '/');
    if (!x.regular || !x.verified || path.contains(':') || path.contains('\u0000') ||
        path.split('/').any((p) => p.isEmpty || p == '.' || p == '..') ||
        x.bytes < 1 || x.bytes > maxOutput - _bytes ||
        format(path) == Format.metadata || !_same(t, owner)) return null;
    final attempt = Object();
    _extracting = attempt;
    _bytes += x.bytes;
    // Charge bytes even on failure. Only installed children increase depth.
    try {
      final v = await port.extract(current.handle, id, access: a,
          limit: x.bytes, entries: maxEntries - _entries);
      return _accept(v, a, t, owner, parent: current, expected: x);
    } finally {
      if (identical(_extracting, attempt)) _extracting = null;
    }
  }

  bool control(Player action, {double amount = 0}) {
    final v = _current;
    if (action == Player.close) {
      close();
      return true;
    }
    final a = _access;
    if (a == null || v == null || !permits(v) ||
        !amount.isFinite ||
        !const {Format.video, Format.audio}.contains(v.format))
      return false;
    if (action == Player.speed &&
            !const [0.5, 1.0, 1.5, 2.0].contains(amount) ||
        action == Player.seek && amount < 0 ||
        action == Player.zoom && amount <= 0)
      return false;
    if (action == Player.next) return false; // A swipe must call next with a new reference and a fresh permit.
    port.play(
      a, v.handle,
      action,
      action == Player.back10
          ? -10
          : action == Player.ahead10
          ? 10
          : amount,
    );
    return permits(v);
  }

  Future<FileView?> next(String room, String reference, int epoch,
      {Object? opener, void Function()? onClose}) =>
      open(room, reference, epoch, tapped: true, opener: opener, onClose: onClose);
  Future<bool> share({required bool explicit}) async {
    final v = _current, a = _access;
    if (!explicit || a == null || v == null || !permits(v)) return false;
    await port.exportToApp(a, v.handle);
    return permits(v);
  }

  void closeFor(Object opener) {
    if (identical(_opener, opener)) close();
  }

  void close() {
    ++_token;
    if (_closing) return;
    _closing = true;
    final a = _access, notify = _onClose;
    _onClose = null;
    _opener = null;
    _access = null;
    _lineage = const [];
    _extracting = null;
    _depth = _entries = _bytes = 0;
    _current = null;
    try {
      a?.revoke();
      try {
        notify?.call();
      } finally {
        port.stopAndWipe();
      }
    } finally {
      _closing = false;
    }
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    session.detach(close);
    close();
  }
}
