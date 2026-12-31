import 'viewer.dart';
import 'decode_proof.dart';

final class ViewChain {
  final ViewAccess access;
  final _views = <FileView>[];
  final _tokens = <Object>[];
  int _entries = 0, _bytes = 0;
  bool _dead = false, _busy = false;
  Child? _reserved;

  ViewChain(this.access);

  bool get live {
    if (_dead || _busy) return false;
    _busy = true;
    try {
      return !access.revoked && !_dead;
    } finally {
      _busy = false;
    }
  }

  List<String> get handles =>
      List<String>.unmodifiable(_views.map((view) => view.handle));
  FileView? get current => _views.isEmpty ? null : _views.last;

  void _checkLive() {
    if (_dead || access.revoked || _dead) {
      throw StateError('Inactive view chain');
    }
  }

  Child reserve(String handle, String id, int entries, int limit) {
    if (_busy || _dead) throw StateError('Unavailable view chain');
    _busy = true;
    try {
      _checkLive();
      final leaf = current;
      if (leaf == null ||
          leaf.handle != handle ||
          leaf.format != Format.archive ||
          _reserved != null ||
          _views.length > Viewer.maxDepth ||
          _entries > Viewer.maxEntries ||
          entries != Viewer.maxEntries - _entries) {
        throw StateError('Invalid child reservation');
      }
      final child = leaf.children.singleWhere((child) => child.id == id);
      if (!child.regular ||
          !child.verified ||
          Viewer.format(child.name) == Format.metadata ||
          child.bytes <= 0 ||
          child.bytes > Viewer.maxOutput - _bytes ||
          limit != child.bytes) {
        throw StateError('Invalid child reservation');
      }
      _checkLive();
      _bytes += child.bytes;
      _reserved = child;
      return child;
    } finally {
      _busy = false;
    }
  }

  FileView add(DecodeProof proof, Object token, int entries, int limit,
      {Child? expected}) {
    if (_busy || _dead) throw StateError('Unavailable view chain');
    _busy = true;
    try {
      _checkLive();
      if ((_views.isEmpty != (expected == null)) ||
          !identical(expected, _reserved) ||
          _tokens.any((installed) => identical(installed, token))) {
        throw StateError('Invalid view lineage');
      }
      final remaining = Viewer.maxEntries - _entries;
      final view = checkDecode(
        proof,
        access,
        token,
        entries: entries < remaining ? entries : remaining,
        limit: limit,
        expected: expected,
      );
      if (_views.any((installed) => installed.handle == view.handle)) {
        throw StateError('Duplicate view handle');
      }
      _checkLive();
      _entries += view.children.length;
      _views.add(view);
      _tokens.add(token);
      _reserved = null;
      return view;
    } finally {
      _busy = false;
    }
  }

  void retire(void Function(Object) wipe) {
    if (_dead) return;
    _dead = true;
    final tokens = _tokens.toList(growable: false);
    _tokens.clear();
    _views.clear();
    _reserved = null;
    _entries = 0;
    _bytes = 0;
    for (final token in tokens.reversed) {
      try {
        wipe(token);
      } catch (_) {}
    }
  }
}
