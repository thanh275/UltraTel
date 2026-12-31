import '../chat/session_transfer.dart';
import '../access/controller.dart';

typedef InboxProjectionRef = ({
  String ref,
  String kind,
  String projection,
  int revision,
});

/// The trusted protected device store must synchronously recheck the exact
/// stamp, generation, every handle binding, permitted purposes, expiry and
/// projection revision. Resolution returns the current typed InboxPage,
/// never raw JSON. Preview authorization must check every ref for the room.
abstract interface class InboxProjector {
  Object? resolveInbox(Stamp stamp, List<InboxProjectionRef> refs, String? cursor);
  bool authorizePreview(Stamp stamp, String room, List<InboxProjectionRef> refs);
}

SessionRequest inboxRequest(
  Stamp stamp,
  String operation,
  Map<String, Object> fields,
  InboxProjector store,
  bool Function() live,
) {
  const maxSafe = 9007199254740991;
  final scalar = RegExp(r'^[A-Za-z0-9_.-]{1,1024}$');

  String safe(Object? value) {
    if (value is! String || !scalar.hasMatch(value)) {
      throw const FormatException();
    }
    return value;
  }

  void check() {
    if (!stamp.valid || !live() || !stamp.valid) throw const FormatException();
  }

  try {
    check();
    final input = Map<String, Object>.of(fields);
    final query = <String, String>{};
    final int limit;
    final String? room;
    if (operation == 'loadInbox') {
      final value = input.remove('limit');
      if (value is! int || value < 1 || value > 100) {
        throw const FormatException();
      }
      limit = value;
      room = null;
      query['limit'] = value.toString();
      if (input.containsKey('cursor')) {
        query['cursor'] = safe(input.remove('cursor'));
      }
    } else if (operation == 'peekConversation') {
      final id = input.remove('id');
      if (id is! String || !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(id)) {
        throw const FormatException();
      }
      room = id;
      limit = 4;
    } else {
      throw const FormatException();
    }
    if (input.isNotEmpty) throw const FormatException();

    Object decode(Object? json) {
      try {
        check();
        if (json is! Map) throw const FormatException();
        final page = Map<Object?, Object?>.of(json);
        final generation = page.remove('generation');
        final more = page.remove('more');
        final rows = page.remove('rows');
        if (generation is! int || generation < 1 || generation > maxSafe ||
            generation != stamp.generation || more is! bool ||
            room != null && more || rows is! List || rows.length > limit) {
          throw const FormatException();
        }
        final cursor = more ? safe(page.remove('cursor')) : null;
        if (page.isNotEmpty || more && cursor == query['cursor']) {
          throw const FormatException();
        }
        final refs = <InboxProjectionRef>[];
        final handles = <String>{};
        final projections = <String>{};
        for (final row in rows) {
          if (row is! Map || refs.length >= limit) throw const FormatException();
          final item = Map<Object?, Object?>.of(row);
          final ref = safe(item.remove('ref'));
          final kind = safe(item.remove('kind'));
          final projection = safe(item.remove('projection_ref'));
          final revision = item.remove('revision');
          if (item.isNotEmpty || revision is! int || revision < 1 ||
              revision > maxSafe || !handles.add(ref) ||
              !projections.add(projection)) {
            throw const FormatException();
          }
          refs.add((ref: ref, kind: kind, projection: projection, revision: revision));
        }
        final snapshot = List<InboxProjectionRef>.unmodifiable(refs);
        check();
        if (room != null) {
          final allowed = store.authorizePreview(stamp, room, snapshot);
          check();
          if (!allowed) throw const FormatException();
          return List<String>.unmodifiable(snapshot.map((row) => row.ref));
        }
        final result = store.resolveInbox(stamp, snapshot, cursor);
        check();
        if (result == null) throw const FormatException();
        return result;
      } catch (_) {
        throw const FormatException();
      }
    }

    check();
    return (
      operation: operation,
      resource: room,
      query: Map<String, String>.unmodifiable(query),
      body: null,
      decode: decode,
    );
  } catch (_) {
    throw const FormatException();
  }
}
