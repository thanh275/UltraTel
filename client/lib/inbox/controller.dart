import 'dart:async';

import '../chat/session.dart';
import '../sync/cursor.dart' show Visibility;

enum Entry { swipeLeft, swipeRight, hold, context, key, multi }

enum RowAction {
  pin,
  unpin,
  mute,
  unmute,
  read,
  unread,
  delete,
  clear,
  block,
  select,
}

final class InboxRow {
  final String id, kind, title, avatar, preview, status, activity, sender;
  final String? draftRef;
  final int unread, revision;
  final DateTime? time;
  final bool pinned, muted, reminder, stranger;
  const InboxRow(
    this.id,
    this.kind,
    this.title,
    this.avatar,
    this.preview,
    this.status,
    this.activity,
    this.sender,
    this.unread,
    this.revision,
    this.time,
    this.pinned,
    this.muted,
    this.reminder,
    this.stranger, {
    this.draftRef,
  });
}

final class InboxPage {
  final List<InboxRow> rows;
  final bool more;
  final String? next;
  const InboxPage(this.rows, this.more, this.next);
}

final class InboxController {
  String? _next;
  int? _rowsEpoch, _previewEpoch;
  int? _rowsGen, _previewGen;
  // Keep revision numbers only, never a hidden row or preview.
  final _highest = <String, int>{};
  (int, int)? _floorOwner;
  // The installed runtime supplies the same PrivateData in both roles.
  int? _generation() {
    final source = session.transport;
    try {
      if (source is! Visibility || !session.open) return null;
      final gen = (source as Visibility).generation;
      return session.open && gen == (source as Visibility).generation ? gen : null;
    } catch (_) {
      return null;
    }
  }

  bool _readable(int? epoch, int? gen, int run, {bool preview = false}) =>
      gen != null && epoch != null && gen == _generation() &&
      session.epoch == epoch && run == (preview ? _peek : _turn);
  String? get nextCursor => _readable(_rowsEpoch, _rowsGen, _turn) ? _next : null;
  final ChatSession session;
  int _turn = 0, _peek = 0;
  List<InboxRow> _rows = const [];
  List<String> _preview = const [];
  InboxRow? _previewRow;
  InboxController(this.session) {
    final bind = Zone.current[InboxController];
    if (bind is void Function(int Function(), int Function())) {
      bind(() => _turn, () => _peek);
    }
    session.attach(clear);
  }
  List<InboxRow> get rows =>
      _readable(_rowsEpoch, _rowsGen, _turn) ? _rows : const [];
  List<String> get currentPreview =>
      _readable(_previewEpoch, _previewGen, _peek, preview: true) ? _preview : const [];
  void clear() {
    ++_turn;
    if (_floorOwner?.$1 != session.epoch) {
      _highest.clear();
      _floorOwner = null;
    }
    _rowsEpoch = _rowsGen = null;
    _next = null;
    _rows = const [];
    closePreview();
  }

  void closePreview() {
    ++_peek;
    _previewRow = null;
    _previewEpoch = _previewGen = null;
    _preview = const [];
  }

  Future<bool> loadInbox({String? cursor, int limit = 40}) async {
    final scope = Zone.current[this];
    final caller = scope is bool Function(int)? Function() ? scope() : null;
    final epoch = session.epoch, run = ++_turn;
    if (limit < 1 || limit > 100) return false;
    final gen = _generation();
    bool live() => gen != null && _readable(epoch, gen, run) &&
        (caller == null || caller(gen));
    if (gen == null || !live() || cursor != null && (_rowsEpoch != epoch ||
        _rowsGen != gen || cursor != _next)) return false;
    final owner = (epoch, gen);
    if (_floorOwner != owner) {
      _highest.clear();
      _floorOwner = owner;
    }
    try {
      final page = await session.submit<InboxPage>('loadInbox', {
        'limit': limit,
        if (cursor != null) 'cursor': cursor,
      }, write: false);
      if (!live() || page == null || page.rows.length > limit ||
          page.more && (page.next == null || page.next!.isEmpty ||
              page.next == cursor)) return false;
      final baseline = <String, InboxRow>{
        if (_rowsEpoch == epoch && _rowsGen == gen) for (final r in _rows) r.id: r,
      };
      final unique = <String, InboxRow>{if (cursor != null) ...baseline};
      for (final r in page.rows) {
        if (!live()) return false;
        final floor = _highest[r.id];
        final old = unique[r.id] ?? baseline[r.id];
        if (floor != null && r.revision < floor) {
          // Only an already visible row can survive a regressing response.
          if (old != null && old.revision >= floor) unique[r.id] = old;
          continue;
        }
        unique[r.id] = old != null && old.revision > r.revision ? old : r;
      }
      final rows = List<InboxRow>.unmodifiable(unique.values);
      final next = page.more ? page.next : null;
      if (!live() || _floorOwner != owner) return false;
      final target = _previewRow;
      // A scoped refresh already closed its preview at cover. Only revoke
      // a still-pending or displayed row if this commit actually replaces it.
      if (target != null && !identical(unique[target.id], target)) closePreview();
      for (final r in rows) {
        _highest[r.id] = r.revision;
      }
      _rowsEpoch = epoch;
      _rowsGen = gen;
      _next = next;
      _rows = rows;
      return true;
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  List<RowAction> actionsFor(Entry entry, InboxRow row) {
    if (!session.open) return const [];
    final pin = row.pinned ? RowAction.unpin : RowAction.pin;
    final mute = row.muted ? RowAction.unmute : RowAction.mute;
    final read = row.unread > 0 || row.reminder
        ? RowAction.read
        : RowAction.unread;
    if (entry == Entry.swipeLeft) return [pin, mute, RowAction.delete];
    if (entry == Entry.swipeRight) return [read];
    return [
      pin,
      mute,
      read,
      if (entry != Entry.multi) RowAction.select,
      RowAction.clear,
      if (row.kind == 'direct' && entry != Entry.multi) RowAction.block,
      RowAction.delete,
    ];
  }

  Future<bool> flag(
    InboxRow row,
    Entry entry,
    RowAction action,
    String op,
  ) async {
    final epoch = session.epoch, run = _turn, gen = _rowsGen;
    bool live() => _readable(epoch, gen, run) && _rowsGen == gen &&
        _rowsEpoch == epoch && run == _turn && _rows.any((r) => identical(r, row));
    try {
      if (!live() || !actionsFor(entry, row).contains(action) ||
          action.index > RowAction.unread.index || !live()) return false;
      final done = await session.submit<bool>('setFlags', {
        'id': row.id,
        'revision': row.revision,
        'action': action.name,
      }, id: op);
      return done == true && live();
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<bool> preview(String room) async {
    closePreview();
    final epoch = session.epoch, run = _peek;
    final target = _rows.where((row) => row.id == room).firstOrNull;
    if (room.isEmpty || target == null || _rowsEpoch != epoch) return false;
    _previewRow = target;
    final gen = _generation();
    bool live() => _readable(epoch, gen, run, preview: true) &&
        identical(_previewRow, target) && _rowsGen == gen && _rowsEpoch == epoch &&
        _rows.any((row) => identical(row, target));
    if (!live()) return false;
    try {
      final refs = await session.submit<List<String>>('peekConversation', {
        'id': room,
      }, write: false);
      if (!live() || refs == null) return false;
      final preview = List<String>.unmodifiable(refs);
      if (!live()) return false;
      _previewGen = gen;
      _previewEpoch = epoch;
      _preview = preview;
      return true;
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }
}
