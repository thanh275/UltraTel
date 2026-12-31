import 'dart:async';

import '../chat/session.dart';

// The adapter resolves only currently authorized projections. Never write this
// text, an index, queries, or snippets to disk or to a transport.
enum SearchField { name, alias, username, phone, group, body, filename }

final class Document {
  final String room, id, kind, sender;
  final int revision;
  final DateTime? sent, expires;
  final Map<SearchField, String> fields;
  Document(
    this.room,
    this.id,
    this.kind,
    this.sender,
    this.revision,
    Map<SearchField, String> visible, {
    this.sent,
    this.expires,
  }) : fields = Map.unmodifiable(visible);
}

final class HistoryPage {
  final int generation;
  final String? next;
  final bool more;
  final List<Document> items;
  const HistoryPage(this.generation, this.next, this.more, this.items);
}

final class Change {
  final String event, kind, subject, room;
  final int seq;
  // Mandatory on M2 rows; other streams are not syncEvents grants.
  final int? revision;
  const Change(this.event, this.kind, this.subject, this.room, this.seq,
      {this.revision});
}

final class Delta {
  final String cursor;
  final int generation, through;
  final bool snapshot, more;
  final List<Change> changes;
  const Delta(
    this.cursor,
    this.generation,
    this.through,
    this.snapshot,
    this.more,
    this.changes,
  );
}

abstract interface class Visibility {
  int get generation;
  DateTime? trustedNow();
  bool visible(Document doc);
  bool fieldAllowed(Document doc, SearchField field);
  // The attachment port checks a fresh grant; it isn't invoked during paging.
  Future<bool> fetchOnTap(Document doc);
}

final class Hit {
  final String room, id;
  final int revision;
  final SearchField field;
  final int start, end;
  const Hit(
    this.room,
    this.id,
    this.revision,
    this.field,
    this.start,
    this.end,
  );
}

final class Filter {
  final String? room, sender, kind;
  final DateTime? day;
  const Filter({this.room, this.sender, this.kind, this.day});
  bool includes(Document d) {
    if (room != null && d.room != room ||
        sender != null && sender != d.sender ||
        kind != null && d.kind != kind)
      return false;
    final date = day;
    if (date == null) return true;
    final s = date.isUtc ? d.sent?.toUtc() : d.sent?.toLocal();
    return s != null &&
        s.year == date.year &&
        s.month == date.month &&
        s.day == date.day;
  }
}

// UTF-16 offsets are needed for highlights even when a tone uses combining marks.
final class Folded {
  final List<int> start = [], end = [];
  late final String value;
  static const substitutions = {
    'a': 'àáạảãâầấậẩẫăằắặẳẵ',
    'e': 'èéẹẻẽêềếệểễ',
    'i': 'ìíịỉĩ',
    'o': 'òóọỏõôồốộổỗơờớợởỡ',
    'u': 'ùúụủũưừứựửữ',
    'y': 'ỳýỵỷỹ',
    'd': 'đ',
  };
  Folded(String source) {
    final b = StringBuffer();
    int i = 0;
    for (final r in source.runes) {
      final raw = String.fromCharCode(r);
      final from = i;
      i += raw.length;
      if (r >= 0x300 && r <= 0x36f) {
        if (end.isNotEmpty) end.last = i;
        continue;
      }
      var piece = raw.toLowerCase();
      for (final pair in substitutions.entries) {
        if (pair.value.contains(piece)) {
          piece = pair.key;
          break;
        }
      }
      b.write(piece);
      for (var j = 0; j < piece.length; j++) {
        start.add(from);
        end.add(i);
      }
    }
    value = b.toString();
  }
}

final class CursorController {
  final ChatSession session;
  final Visibility rights;
  final Map<(String, String), Document> _docs = {};
  final Map<String, (String, int)> _older = {};
  final Map<String, int> _requests = {};
  int _nonce = 0, _find = 0, _seq = 0, _sync = 0, _lifetime = 0;
  int _mutation = 0, _draftTurn = 0, _pageTurn = 0;
  int _externalProjection = 0;
  int _binding = 0;
  int? _generation, _boundEpoch;
  bool Function()? _readTurn;
  final Set<Hit> _hits = Set<Hit>.identity();
  final Map<String, int> _drafts = {};
  final Map<(String, String), int> _removed = {};
  final Map<(String, String), int> _highest = {};
  String? _cursor;
  CursorController(this.session, this.rights) {
    final bind = Zone.current[CursorController];
    if (bind is void Function(int Function(), int Function(), int Function(),
        int? Function(String))) {
      bind(() => _pageTurn, () => _sync, () => _externalProjection,
          (String room) => _older[room]?.$2);
    }
    session.attach(clear);
  }
  void _purge({bool keepPagination = false}) {
    ++_nonce;
    ++_find;
    ++_mutation;
    _hits.clear();
    _docs.clear();
    if (!keepPagination) _older.clear();
    _requests.clear();
    _drafts.clear();
  }

  void purge() {
    ++_sync;
    _purge();
  }

  void clear() {
    purge();
    if (_boundEpoch != session.epoch) _forgetLifetime();
    _cursor = null;
    _seq = 0;
  }

  void _forgetLifetime() {
    ++_lifetime;
    _highest.clear();
    _removed.clear();
    _readTurn = null;
    _boundEpoch = null;
    _generation = null;
  }

  int? _bind({bool Function(int)? accepts}) {
    final epoch = session.epoch, n = _nonce, claim = ++_binding;
    final retained = session.gate.bindReadTurn();
    final sameGeneration = session.gate.bindProjection();
    bool current() => retained() && epoch == session.epoch && n == _nonce && claim == _binding;
    final int gen;
    try {
      if (!session.open || !current()) return null;
      gen = rights.generation;
      if (!current() || !session.open || !current() ||
          gen != rights.generation || !current() || !sameGeneration(gen) || !current()) return null;
      if (accepts != null && (!accepts(gen) || !current())) return null;
    } catch (_) {
      return null;
    }
    if (_generation != gen || _boundEpoch != epoch || _readTurn?.call() != true) {
      if (_generation != null) {
        // A lifetime change cancels old work, not this new owner's sync turn.
        _purge();
        _cursor = null;
        _seq = 0;
      }
      _forgetLifetime();
    }
    _readTurn = retained;
    _boundEpoch = epoch;
    _generation = gen;
    return gen;
  }

  bool _live(int epoch, int gen, int n) =>
      _nonce == n && _boundEpoch == epoch && epoch == session.epoch &&
      session.open && rights.generation == gen && session.open && rights.generation == gen &&
      session.epoch == epoch && _generation == gen && _nonce == n &&
      _readTurn?.call() == true;

  bool _permitted(Document d) {
    if (!session.open ||
        d.id.isEmpty ||
        d.room.isEmpty ||
        d.revision < 1 ||
        d.kind == 'removed' ||
        !rights.visible(d))
      return false;
    final at = rights.trustedNow();
    return at != null && (d.expires == null || at.isBefore(d.expires!));
  }

  void evict() => _writeProjection((live) { _evict(live); });

  void _writeProjection(void Function(bool Function()) apply) {
    final page = _pageTurn, sync = _sync, other = _externalProjection;
    bool ownsRead() => page == _pageTurn && sync == _sync && other == _externalProjection;
    final gen = _bind(accepts: (_) => ownsRead());
    if (gen == null || !ownsRead()) return;
    final epoch = session.epoch, n = _nonce, mutation = _mutation;
    bool owns() => ownsRead() && mutation == _mutation && n == _nonce && epoch == session.epoch;
    bool live() => owns() && _live(epoch, gen, n) && owns();
    try {
      if (live()) apply(live);
    } catch (_) {
      try {
        if (!live()) return;
      } catch (_) {
        return;
      }
      rethrow;
    }
  }

  bool _evict(bool Function() live) {
    final changed = <(String, String), Document?>{};
    for (final entry in _docs.entries.toList()) {
      if (!live()) return false;
      final old = entry.value;
      final safe = _project(old, live);
      if (!live()) return false;
      // _project is a strict subset or an identical projection. Do not
      // replace an unchanged document, since it owns outstanding reads.
      if (safe == null || safe.fields.length != old.fields.length) {
        changed[entry.key] = safe;
      }
    }
    if (!live()) return false;
    if (changed.isEmpty) return true;
    ++_mutation;
    ++_externalProjection;
    _hits.removeWhere((h) => changed.containsKey((h.room, h.id)));
    for (final entry in changed.entries) {
      final value = entry.value;
      if (value == null) {
        _docs.remove(entry.key);
      } else {
        _docs[entry.key] = value;
      }
    }
    return true;
  }

  Document? _project(Document d, bool Function() live) {
    if (!live() || !_permitted(d) || !live()) return null;
    final fields = <SearchField, String>{};
    for (final p in d.fields.entries) {
      if (!live()) return null;
      final allowed = rights.fieldAllowed(d, p.key);
      if (!live()) return null;
      if (allowed) fields[p.key] = p.value;
    }
    if (!_permitted(d) || !live()) return null;
    return Document(d.room, d.id, d.kind, d.sender, d.revision, fields,
        sent: d.sent, expires: d.expires);
  }

  bool _receive(
    Iterable<Document> items,
    bool Function() current, {
    List<Document>? rows,
  }) {
    final mutation = _mutation;
    bool live() => current() && mutation == _mutation;
    final staged = <(String, String), Document?>{};
    final highest = <(String, String), int>{};
    final removed = <(String, String), int>{};
    final output = <(String, String), Document>{};
    for (final d in items) {
      if (!live()) return false;
      final key = (d.room, d.id);
      final floor = removed[key] ?? _removed[key] ?? 0;
      final seen = highest[key] ?? _highest[key] ?? 0;
      if (d.revision < 1 || d.revision < seen || d.revision < floor ||
          d.revision == floor && d.kind != 'removed') continue;
      highest[key] = d.revision;
      output.remove(key);
      if (d.kind == 'removed') {
        staged[key] = null;
        removed[key] = d.revision;
        if (rows != null && d.id.isNotEmpty && d.room.isNotEmpty &&
            rights.visible(d) && live()) {
          final now = rights.trustedNow();
          if (!live()) return false;
          if (d.expires == null || now != null && now.isBefore(d.expires!)) {
            output[key] = Document(d.room, d.id, 'removed', '', d.revision,
                const {}, sent: d.sent, expires: d.expires);
          }
        }
      } else {
        final safe = _project(d, live);
        if (!live()) return false;
        staged[key] = safe;
        if (safe != null && rows != null) output[key] = safe;
      }
    }
    if (!live()) return false;
    ++_mutation;
    // Only openPage supplies rows. Offers and searches are separate writers.
    if (rows == null) ++_externalProjection;
    _hits.removeWhere((h) {
      final key = (h.room, h.id);
      return staged.containsKey(key) && !identical(staged[key], _docs[key]);
    });
    for (final entry in staged.entries) {
      final doc = entry.value;
      if (doc == null) {
        _docs.remove(entry.key);
      } else {
        _docs[entry.key] = doc;
      }
    }
    _highest.addAll(highest);
    _removed.addAll(removed);
    rows?.addAll(output.values);
    return true;
  }

  void offer(Document d) {
    _writeProjection((live) { _receive([d], live); });
  }

  bool _valid(HistoryPage page, String? before, String? room) =>
      page.generation == rights.generation &&
      page.items.length <= 100 &&
      (!page.more ||
          page.next != null && page.next!.isNotEmpty && before != page.next) &&
      page.items.every((d) => room == null || d.room == room);
  Future<HistoryPage?> openPage(String room, {bool older = false}) async {
    final scope = Zone.current[this];
    final caller = scope is bool Function(int)? Function() ? scope() : null;
    final deferred = caller == null || scope == null ? null : Zone.current[scope];
    final sync = _sync, projection = _externalProjection, serial = ++_pageTurn;
    bool retains() => sync == _sync && serial == _pageTurn && projection == _externalProjection;
    bool ownsTurn(int value) => retains() && (caller == null || caller(value)) && retains();
    final gen = _bind(accepts: ownsTurn);
    if (gen == null || !ownsTurn(gen) || room.isEmpty || older && !_older.containsKey(room)) {
      return null;
    }
    final epoch = session.epoch, token = _nonce;
    if (!older) _older.remove(room);
    final before = older ? _older[room]?.$1 : null;
    final turn = (_requests[room] ?? 0) + 1;
    _requests[room] = turn;
    var phase = _mutation;
    bool live() => _live(epoch, gen, token) && _requests[room] == turn &&
        ownsTurn(gen) && phase == _mutation;
    try {
      if (!live()) return null;
      final page = await session.submit<HistoryPage>('pageHistory', {
        'id': room,
        'limit': 60,
        if (before != null) 'cursor': before,
      }, write: false);
      if (!live() || page == null || page.generation != gen ||
          page.items.length > 100 || !live()) return null;
      final stable = HistoryPage(gen, page.next, page.more,
          List<Document>.unmodifiable(page.items));
      if (!live() || !_valid(stable, before, room) || !live()) return null;
      final rows = <Document>[];
      if (!live()) return null;
      if (!_receive(stable.items, live, rows: rows)) return null;
      phase = _mutation;
      final issued = phase;
      bool owned() => ownsTurn(gen) && token == _nonce && issued == _mutation &&
          epoch == session.epoch && epoch == _boundEpoch && gen == _generation &&
          _requests[room] == turn && _readTurn?.call() == true;
      bool stableView() => live() && owned();
      for (final d in rows) {
        final key = (d.room, d.id);
        if (_highest[key] != d.revision || !stableView()) return null;
        if (d.kind == 'removed') {
          if (_removed[key] != d.revision || !rights.visible(d) || !stableView()) return null;
        } else {
          if (!identical(_docs[key], d) || !_permitted(d) || !stableView()) return null;
          for (final field in d.fields.keys) {
            if (!rights.fieldAllowed(d, field) || !stableView()) return null;
          }
        }
      }
      final now = rights.trustedNow();
      if (!stableView() || rows.any((d) => d.expires != null &&
          (now == null || !now.isBefore(d.expires!)))) return null;
      final frozen = List<Document>.unmodifiable(rows);
      bool currentPage() {
        try {
          if (!owned() || !stableView()) return false;
          for (final d in frozen) {
            final key = (d.room, d.id);
            if (_highest[key] != d.revision) return false;
            if (d.kind == 'removed') {
              if (_removed[key] != d.revision || !rights.visible(d) || !stableView()) return false;
            } else {
              if (!identical(_docs[key], d) || !_permitted(d) || !stableView()) return false;
              for (final field in d.fields.keys) {
                if (!rights.fieldAllowed(d, field) || !stableView()) return false;
              }
            }
          }
          final at = rights.trustedNow();
          if (frozen.any((d) => at == null && d.kind != 'removed' ||
              d.expires != null && (at == null || !at.isBefore(d.expires!)))) return false;
          return stableView() && owned();
        } catch (_) {
          return false;
        }
      }
      void acceptCursor() {
        if (!owned()) throw StateError('stale page');
        if (stable.more) {
          _older[room] = (stable.next!, serial);
        } else {
          _older.remove(room);
        }
      }
      void handoff() {
        if (deferred is void Function(void Function())) {
          deferred(acceptCursor);
        } else {
          acceptCursor();
        }
      }
      return _IssuedPage(gen, stable.next, stable.more, frozen, currentPage, handoff);
    } catch (_) {
      try {
        if (!live() || phase != _mutation) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  Future<bool> tapAttachment(String room, String id) async {
    final gen = _bind();
    if (gen == null) return false;
    final epoch = session.epoch, n = _nonce;
    final key = (room, id);
    final d = _docs[key];
    if (d == null || !{'image', 'video', 'file', 'voice'}.contains(d.kind)) {
      return false;
    }
    bool live() => _live(epoch, gen, n) && identical(_docs[key], d);
    Document? issued;
    bool allowed() {
      if (!live() || !_permitted(d) || !live()) return false;
      final sent = issued;
      if (sent == null) return true;
      for (final field in sent.fields.keys) {
        if (!rights.fieldAllowed(d, field) || !live()) return false;
      }
      return _permitted(d) && live();
    }
    try {
      if (!allowed()) return false;
      final ok = await session.withSession<bool>((_) async {
        if (!live()) return false;
        final safe = _project(d, live);
        if (safe == null || !live()) return false;
        issued = safe;
        if (!allowed()) return false;
        return rights.fetchOnTap(safe);
      });
      return ok == true && issued != null && allowed();
    } catch (_) {
      try {
        if (!allowed()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<int?> saveDraft(
    String room,
    int version,
    String operation,
    String? sealedText,
  ) async {
    if (room.isEmpty || version < 0 || sealedText == '') return null;
    final gen = _bind();
    if (gen == null) return null;
    final epoch = session.epoch, n = _nonce;
    final turn = ++_draftTurn;
    _drafts[room] = turn;
    ++_externalProjection;
    bool live() => _live(epoch, gen, n) && _drafts[room] == turn;
    try {
      if (!live()) return null;
      final next = await session.submit<int>('saveDraft', {
        'id': room,
        'revision': version,
        if (sealedText != null) 'sealed_text': sealedText,
      }, id: operation);
      return live() && next != null && next > version ? next : null;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  Future<bool> applyDelta(
    Future<bool> Function(List<Change> changes, bool snapshot) update, {
    required bool Function(List<Change>, bool) invalidateAccess,
  }) async {
    final run = ++_sync, pageTurn = _pageTurn, projection = _externalProjection;
    final scope = Zone.current[update];
    final fence = scope is (int, int? Function(), void Function(bool Function()))
        ? scope : null;
    bool ownsPages() {
      final count = fence == null ? 0 : fence.$2();
      return projection == _externalProjection && count != null && count >= 0 &&
          pageTurn + count == _pageTurn;
    }
    final gen = _bind(accepts: (value) => run == _sync &&
        (fence == null || value == fence.$1) && ownsPages());
    if (gen == null || run != _sync) return false;
    final epoch = session.epoch, lifetime = _lifetime;
    bool live() => run == _sync && lifetime == _lifetime && epoch == session.epoch &&
        session.open && rights.generation == gen && session.open && rights.generation == gen &&
        session.epoch == epoch && _boundEpoch == epoch &&
        _generation == gen && run == _sync && lifetime == _lifetime &&
        _readTurn?.call() == true;
    bool reject() {
      // The scoped coordinator clears its whole projection on a current failure.
      if (fence == null && live() && ownsPages()) clear();
      return false;
    }
    const groupKinds = <String>{
      'group.changed', 'group.policy', 'group.joined', 'peer.restarted',
    };
    const roomlessKinds = <String>{
      'quota.changed', 'quota.reserved', 'object.staged', 'object.ready',
      'reference.revoked',
    };
    const syncKinds = <String>{
      ...groupKinds, ...roomlessKinds, 'attachment.committed',
      'alert.ready', 'consent.changed', 'contact.changed',
      'contact.joined', 'conversation.cleared', 'device.revoked',
      'draft.changed', 'history.page', 'inbox.changed',
      'message.changed', 'message.created', 'message.edited',
      'message.removed', 'notice.created', 'policy.changed',
      'privacy.changed', 'profile.changed', 'read.changed',
      'retention.changed', 'settings.changed', 'sync.delta',
      'target.changed',
    };
    final seen = <String>{}, visited = <String>{};
    try {
      while (live()) {
        final prev = _cursor, base = _seq;
        if (prev != null && !visited.add(prev)) return reject();
        final fields = Map<String, Object>.unmodifiable({
          'limit': 100,
          'generation': gen,
          if (prev != null) 'cursor': prev,
        });
        final delta = await session.withSession<Delta>((stamp) {
          if (!stamp.valid || stamp.generation != gen || !live() ||
              prev != _cursor || base != _seq) throw StateError('stale sync');
          return session.transport.request<Delta>(stamp, 'syncEvents', fields, null);
        });
        if (!live() || delta == null) return false;
        if (delta.generation != gen || delta.cursor.isEmpty ||
            delta.through < 0 || delta.more && delta.cursor == prev ||
            delta.changes.length > 100 || prev == null && !delta.snapshot) {
          return reject();
        }
        final changes = List<Change>.unmodifiable(delta.changes);
        if (!live()) return false;
        final unchanged = !delta.more && delta.cursor == prev &&
            changes.isEmpty && delta.through == base;
        if (changes.length > 100 || !unchanged && visited.contains(delta.cursor)) {
          return reject();
        }
        var last = base;
        for (final e in changes) {
          if (e.event.isEmpty || !seen.add(e.event) ||
              e.seq != ++last || e.subject.isEmpty || e.kind.isEmpty ||
              (e.revision ?? 0) < 1) return reject();
        }
        if (delta.snapshot
            ? changes.isNotEmpty || delta.more || delta.through < base
            : last != delta.through || delta.more && last == base) {
          return reject();
        }
        if (!live()) return false;
        if (unchanged && !delta.snapshot) return ownsPages();
        // A verified stream can retire capabilities even after navigation.
        // Do not send arbitrary push payloads or publish data on this path.
        final revoked = changes.any((e) => e.kind == 'device.revoked' ||
            e.kind == 'generation.changed');
        if (!revoked && (delta.snapshot || changes.isNotEmpty)) {
          if (!invalidateAccess(changes, delta.snapshot) || !live()) return false;
          // Keep known invalidations. Do not advance across an unknown kind
          // or pass its payload to the application.
          if (changes.any((e) => !syncKinds.contains(e.kind) ||
              groupKinds.contains(e.kind) && (e.room.isEmpty || e.subject != e.room) ||
              e.kind == 'attachment.committed' && e.room.isEmpty ||
              roomlessKinds.contains(e.kind) && e.room.isNotEmpty)) return reject();
        }
        if (!ownsPages()) {
          // A displaced page may revoke access, never publish ordinary data.
          final interrupts = List<Change>.unmodifiable(changes.where((e) =>
              e.kind == 'device.revoked' || e.kind == 'generation.changed'));
          if (interrupts.isNotEmpty && live()) {
            await update(interrupts, false);
          }
          return false;
        }
        if (delta.snapshot || changes.isNotEmpty) {
          // Invalidate documents, hits and pending reads immediately. A
          // page token alone grants no access. Never restore cleared data.
          _purge(keepPagination: fence != null && !revoked);
          if (fence != null) {
            final ticket = _nonce, pages = _pageTurn;
            var handed = false;
            bool retire() {
              if (handed || ticket != _nonce || run != _sync || pages != _pageTurn ||
                  projection != _externalProjection || epoch != session.epoch ||
                  lifetime != _lifetime || gen != _generation || epoch != _boundEpoch ||
                  _readTurn?.call() != true) {
                return false;
              }
              handed = true;
              _older.clear();
              return true;
            }
            fence.$3(retire);
          }
          if (!live() || !revoked && !ownsPages()) return false;
          final applied = await update(revoked ? List<Change>.unmodifiable(changes.where(
              (e) => e.kind == 'device.revoked' || e.kind == 'generation.changed')) : changes,
              delta.snapshot);
          if (revoked || !applied) return false;
          if (!live() || !ownsPages()) return false;
        }
        if (!live() || !ownsPages()) return false;
        _cursor = delta.cursor;
        _seq = delta.through;
        if (!delta.more) return true;
      }
      return false;
    } catch (_) {
      try {
        if (!live() || !ownsPages()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<List<Hit>?> search(
    String query,
    Filter filter, {
    bool includeOlder = true,
  }) async {
    final pageSerial = _pageTurn, sync = _sync;
    bool ownsRead() => pageSerial == _pageTurn && sync == _sync;
    final gen = _bind(accepts: (_) => ownsRead());
    if (gen == null || !ownsRead()) return null;
    final epoch = session.epoch, n = _nonce, run = ++_find;
    ++_externalProjection;
    _hits.clear();
    final word = Folded(query.trim()).value;
    if (word.isEmpty && filter.room == null && filter.day == null &&
        filter.sender == null && filter.kind == null) return const <Hit>[];
    var projection = _mutation;
    bool retained() => ownsRead() && run == _find && projection == _mutation;
    bool live() => retained() && _live(epoch, gen, n) && retained();
    try {
      if (includeOlder) {
        String? before;
        final known = <String>{};
        while (live()) {
          final page = await session.submit<HistoryPage>('searchHistory', {
            'limit': 100,
            if (filter.room != null) 'chat': filter.room!,
            if (before != null) 'cursor': before,
          }, write: false);
          if (!live() || page == null || page.generation != gen ||
              page.items.length > 100 || !live()) return null;
          final stable = HistoryPage(gen, page.next, page.more,
              List<Document>.unmodifiable(page.items));
          if (!live() || !_valid(stable, before, filter.room) || !live()) return null;
          if (page.more && !known.add(page.next!)) return null;
          if (!live()) return null;
          if (!_receive(stable.items, live)) return null;
          projection = _mutation;
          if (!live() || projection != _mutation) return null;
          if (!page.more) break;
          before = page.next;
        }
      }
      if (!live()) return null;
      if (!_evict(live)) return null;
      projection = _mutation;
      if (!live() || projection != _mutation) return null;
      bool current() => live() && projection == _mutation;
      final results = <Hit>[];
      for (final d in _docs.values.toList()) {
        if (!current()) return null;
        if (!filter.includes(d) || !_permitted(d)) continue;
        if (!current()) return null;
        if (word.isEmpty) {
          for (final field in const [SearchField.body, SearchField.filename]) {
            final text = d.fields[field];
            if (text == null || text.isEmpty) continue;
            final allowed = rights.fieldAllowed(d, field);
            if (!current()) return null;
            if (!allowed) continue;
            var end = 0;
            for (final rune in text.runes.take(40)) {
              end += rune > 0xffff ? 2 : 1;
            }
            results.add(Hit(d.room, d.id, d.revision, field, 0, end));
            break;
          }
          continue;
        }
        for (final e in d.fields.entries) {
          final allowed = rights.fieldAllowed(d, e.key);
          if (!current()) return null;
          if (!allowed) continue;
          final f = Folded(e.value);
          final i = f.value.indexOf(word);
          if (i < 0) continue;
          results.add(Hit(d.room, d.id, d.revision, e.key,
              f.start[i], f.end[i + word.length - 1]));
          break;
        }
      }
      if (!current()) return null;
      // A later field check can outlive an earlier match. No cursor or
      // caller-visible Hit is accepted from this pass until the final clock.
      final checked = <(Hit, Document)>[];
      for (final h in results) {
        if (!current()) return null;
        final d = _docs[(h.room, h.id)];
        if (d == null || d.revision != h.revision || !d.fields.containsKey(h.field) ||
            !rights.visible(d)) continue;
        if (!current()) return null;
        if (rights.fieldAllowed(d, h.field)) checked.add((h, d));
      }
      if (!current()) return null;
      if (word.isEmpty) {
        checked.sort((a, b) {
          final left = a.$2.sent, right = b.$2.sent;
          if (left == null && right != null) return 1;
          if (left != null && right == null) return -1;
          final time = left == null ? 0 : right!.compareTo(left);
          if (time != 0) return time;
          final room = a.$1.room.compareTo(b.$1.room);
          return room != 0 ? room : a.$1.id.compareTo(b.$1.id);
        });
      }
      final at = checked.isEmpty ? null : rights.trustedNow();
      if (!current()) return null;
      final kept = <Hit>[];
      for (final pair in checked) {
        final h = pair.$1, d = pair.$2;
        if (at != null && identical(d, _docs[(h.room, h.id)]) &&
            (d.expires == null || at.isBefore(d.expires!))) kept.add(h);
      }
      if (!retained()) return null;
      ++_externalProjection;
      _hits.addAll(kept);
      return List<Hit>.unmodifiable(kept);
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  Hit? jump(List<Hit> hits, int current, int step) {
    final gen = _bind();
    if (gen == null || step.abs() != 1) return null;
    final epoch = session.epoch, n = _nonce, run = _find, mutation = _mutation;
    bool live() => _live(epoch, gen, n) && run == _find && mutation == _mutation;
    try {
      if (!live()) return null;
      final count = hits.length;
      for (int i = 1; i <= count; i++) {
        if (!live()) return null;
        final h = hits[(current + i * step) % count];
        if (!live()) return null;
        if (!_hits.contains(h)) continue;
        final d = _docs[(h.room, h.id)];
        if (d != null && d.revision == h.revision &&
            d.fields.containsKey(h.field) && _permitted(d) && live() &&
          rights.fieldAllowed(d, h.field) && live()) {
        final at = rights.trustedNow();
        if (!live()) return null;
        if (at != null && (d.expires == null || at.isBefore(d.expires!))) return h;
      }
      }
      return null;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }
}

// Only openPage creates these views. A scoped reader defers the commit
// until render returns; a direct reader accepts the cursor on next.
final class _IssuedPage extends HistoryPage {
  final bool Function() _current;
  void Function()? _accept;
  _IssuedPage(int generation, String? next, bool more, List<Document> rows,
      this._current, this._accept) : super(generation, next, more, rows);

  // A stale view cannot advance the room, including through a direct read.
  // Discarded pages never advance pagination. Reading twice cannot advance twice.
  @override
  String? get next {
    if (!_current()) throw StateError('stale page');
    _accept?.call();
    _accept = null;
    return super.next;
  }
  @override
  List<Document> get items {
    if (!_current()) throw StateError('stale page');
    return super.items;
  }
}
