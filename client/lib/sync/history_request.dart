import '../chat/session_transfer.dart';
import '../access/controller.dart';
import 'cursor.dart';

/// The protected store must synchronously verify the current stamp, exact
/// handle and projection bindings, revision, ACL and expiry without IO.
abstract interface class HistoryProjector {
  Document? resolveHistory(
    Stamp stamp,
    String? room,
    bool search,
    String ref,
    int revision,
    String kind,
    String projection,
  );
}

SessionRequest historyRequest(
  Stamp stamp,
  String operation,
  Map<String, Object> fields,
  HistoryProjector store,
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
    final search = operation == 'searchHistory';
    if (!search && operation != 'pageHistory') throw const FormatException();
    final limit = input.remove('limit');
    if (limit is! int || limit < 1 || limit > 100) {
      throw const FormatException();
    }
    final query = <String, String>{'limit': limit.toString()};
    final String? room;
    if (!search || input.containsKey('chat')) {
      final id = input.remove(search ? 'chat' : 'id');
      if (id is! String || !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(id)) {
        throw const FormatException();
      }
      room = id;
      if (search) query['chat'] = id;
    } else {
      room = null;
    }
    if (input.containsKey('cursor')) {
      query['cursor'] = safe(input.remove('cursor'));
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
            rows is! List || rows.length > limit) {
          throw const FormatException();
        }
        final cursor = more ? safe(page.remove('cursor')) : null;
        if (page.isNotEmpty || more && cursor == query['cursor']) {
          throw const FormatException();
        }
        final refs = <(String, int, String, String)>[];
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
          refs.add((ref, revision, kind, projection));
        }
        final items = <Document>[];
        final identities = <(String, String)>{};
        for (final (ref, revision, kind, projection) in refs) {
          check();
          final document = store.resolveHistory(
            stamp, room, search, ref, revision, kind, projection,
          );
          check();
          if (document == null || document.revision != revision ||
              document.kind != kind || room != null && document.room != room ||
              document.room.isEmpty || document.id.isEmpty ||
              !identities.add((document.room, document.id))) {
            throw const FormatException();
          }
          items.add(document);
        }
        final result = HistoryPage(
          generation, cursor, more, List<Document>.unmodifiable(items),
        );
        check();
        return result;
      } catch (_) {
        throw const FormatException();
      }
    }

    check();
    return (
      operation: operation,
      resource: search ? null : room,
      query: Map<String, String>.unmodifiable(query),
      body: null,
      decode: decode,
    );
  } catch (_) {
    throw const FormatException();
  }
}
