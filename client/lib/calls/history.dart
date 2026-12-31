import '../chat/session.dart';
import '../sync/cursor.dart' show Folded;

// @K1f
final class HistoryItem {
  final String call, room, label, mode, status, direction;
  final int seq, seconds;
  final DateTime at;
  final bool group;
  const HistoryItem(
    this.call,
    this.room,
    this.label,
    this.mode,
    this.status,
    this.direction,
    this.seq,
    this.seconds,
    this.at,
    this.group,
  );
}

final class HistoryPage {
  final List<HistoryItem> items;
  final int through;
  final String? cursor;
  const HistoryPage(this.items, this.through, this.cursor);
}

final class CallLog {
  final ChatSession session;
  final Map<String, HistoryItem> _items = {};
  final Set<String> _cursors = {};
  int _generation = 0, _through = 0;
  String? _cursor;
  CallLog(this.session) {
    session.attach(clear);
  }
  void clear() {
    _generation++;
    _items.clear();
    _cursors.clear();
    _through = 0;
    _cursor = null;
  }

  void dispose() {
    clear();
    session.detach(clear);
  }

  bool _currentLog(int epoch, int serial) {
    bool owns() => epoch == session.epoch && serial == _generation;
    if (!owns()) return false;
    try {
      return session.open && owns();
    } catch (_) {
      if (!owns()) return false;
      rethrow;
    }
  }

  Future<bool> load({bool more = false}) async {
    final before = _generation, epoch = session.epoch;
    if (!_currentLog(epoch, before) || more && _cursor == null) return false;
    if (!more) clear();
    final old = ++_generation;
    bool valid() => _currentLog(epoch, old);
    try {
      final out = await session.submit<HistoryPage>('callHistory', {
        if (more) 'cursor': _cursor!,
      }, write: false);
      if (out == null || !valid() || out.through < 0 ||
          more && _through != out.through) return false;
      final cursor = out.cursor;
      if (cursor != null && (cursor.isEmpty || _cursors.contains(cursor))) {
        return false;
      }
      final rows = <String, HistoryItem>{};
      int? previous = _items.isEmpty ? null : _items.values.last.seq;
      for (final x in out.items) {
        if (rows.length >= 100 ||
            x.call.trim().isEmpty || x.room.trim().isEmpty ||
            _items.containsKey(x.call) || rows.containsKey(x.call) ||
            x.seq <= 0 || x.seq > out.through ||
            previous != null && x.seq >= previous) return false;
        rows[x.call] = x;
        previous = x.seq;
      }
      if (!valid() || cursor != null && rows.isEmpty) return false;
      _through = out.through;
      _cursor = cursor;
      if (cursor != null) _cursors.add(cursor);
      _items.addAll(rows);
      return true;
    } catch (_) {
      if (!valid()) return false;
      rethrow;
    }
  }

  bool get hasMore => _cursor != null;

  HistoryItem? details(String call) => session.open ? _items[call] : null;
  HistoryItem? chatEvent(String room, String call) {
    final row = details(call);
    return row?.room == room ? row : null;
  }

  Map<DateTime, List<HistoryItem>> byDay({
    String search = '',
    bool missed = false,
  }) {
    final result = <DateTime, List<HistoryItem>>{};
    if (!session.open) return result;
    final term = search.trim();
    final query = Folded(term).value;
    if (term.isNotEmpty && query.isEmpty) return result;
    final list = _items.values.toList()
      ..sort((a, b) {
        final time = b.at.compareTo(a.at);
        return time != 0 ? time : b.seq.compareTo(a.seq);
      });
    for (final x in list) {
      if (missed && x.status != 'missed' ||
          query.isNotEmpty && !Folded(x.label).value.contains(query))
        continue;
      final d = x.at.toLocal();
      (result[DateTime(d.year, d.month, d.day)] ??= []).add(x);
    }
    return result;
  }

  Future<bool> remove(
    List<String> calls,
    String operation, {
    bool all = false,
    bool both = false,
  }) async {
    final before = _generation, epoch = session.epoch;
    if (!_currentLog(epoch, before) || _through == 0) return false;
    final List<String> ids;
    try {
      ids = List<String>.unmodifiable(calls);
    } catch (_) {
      if (epoch != session.epoch || before != _generation || !_currentLog(epoch, before)) return false;
      rethrow;
    }
    if (!_currentLog(epoch, before) || ids.length > 500 ||
        ids.toSet().length != ids.length || all == ids.isNotEmpty ||
        ids.any((id) => !_items.containsKey(id) || both && _items[id]!.group)) return false;
    final data = {'ids': ids, 'all': all, 'both': both, 'through': _through};
    clear();
    final old = _generation;
    bool valid() => _currentLog(epoch, old);
    try {
      final ack = await session.submit<int>('deleteCallHistory', data, id: operation);
      if (ack == null || !valid()) return false;
      clear();
      return true;
    } catch (_) {
      if (!valid()) return false;
      rethrow;
    }
  }
}
