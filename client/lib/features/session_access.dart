part of '../runtime.dart';

typedef CopyLease = ({
  Stamp stamp,
  String source,
  String id,
  String kind,
  int revision,
  String dest,
  bool showAuthor,
  String operation,
  String ref,
  bool Function() current,
  void Function() release,
});

abstract interface class CopySource {
  /// Independently verify the live original, its exact version and kind, and
  /// source and destination rights. Issue a fresh destination-bound opaque
  /// envelope from the protected original, never from UI projections.
  /// At dispatch proofFor must atomically reverify the exact live lease,
  /// operation and request body. Hold ambiguous results without replay,
  /// even after release of the local lease.
  Future<CopyLease?> prepareCopy(Stamp stamp, String source, String id,
      String kind, int revision, String dest, bool showAuthor, String operation);
}

extension _SingleCopy on _ScopedPrivateData {
  Future<bool> _copySingle(Stamp stamp, String source, Map<String, int> copy,
      String dest, bool showAuthor, M4Client client, bool Function() sameClient,
      String Function() operation) async {
    try {
      final session = _session;
      if (session == null || copy.length != 1) return false;
      final epoch = session.epoch;
      final valid = _claim(stamp);
      if (valid == null) return false;
      final turn = _FeatureTurn(this, session, epoch, valid);
      bool live() => sameClient() && turn._current(session) && sameClient();
      final entry = copy.entries.single;
      final id = entry.key, revision = entry.value;
      final identifier = RegExp(r'^[A-Za-z0-9_-]{1,256}$');
      bool token(String value) => value.isNotEmpty && value.length <= 512 &&
          value.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);
      if (!identifier.hasMatch(source) || !identifier.hasMatch(id) ||
          !identifier.hasMatch(dest) || revision < 1 ||
          revision > 9007199254740991 || !live()) return false;

      String? projectedKind() {
        if (!live()) return null;
        final target = row(dest);
        if (!live() || target == null || target.id != dest || !target.canWrite)
          return null;
        final doc = document(source, id);
        if (!live() || doc == null || doc.room != source || doc.id != id ||
            doc.revision != revision ||
            !_documentAllowed(doc, live, expected: stamp) || !live()) return null;
        return doc.kind;
      }

      final result = await _run<bool>(stamp, () async {
        if (!live()) return false;
        final op = operation();
        if (!live() || !token(op)) return false;
        final kind = projectedKind();
        if (kind == null || !live()) return false;
        if (const {'file', 'image', 'video', 'voice'}.contains(kind)) {
          final ok = await batch(stamp, source, copy, 'forward', dest,
              showAuthor, false, op);
          return live() && ok;
        }
        final store = _store;
        if (!const {'text', 'contact', 'location', 'poll'}.contains(kind) ||
            store is! CopySource || !live()) return false;
        final lease = await (store as CopySource).prepareCopy(
            stamp, source, id, kind, revision, dest, showAuthor, op);
        if (lease == null) return false;
        try {
          final issued = lease.stamp;
          if (!live() || !issued.valid || issued.account != stamp.account ||
              issued.device != stamp.device || issued.session != stamp.session ||
              issued.generation != stamp.generation || issued.epoch != stamp.epoch ||
              issued.pinEpoch != stamp.pinEpoch || lease.source != source ||
              lease.id != id || lease.kind != kind || lease.revision != revision ||
              lease.dest != dest || lease.showAuthor != showAuthor ||
              lease.operation != op || !token(lease.ref)) return false;
          bool current() => live() && lease.current() && live();
          if (!current() || projectedKind() != kind || !current()) return false;
          final ok = await client.base.chat.messages.forward(
              id, source, dest, revision, lease.ref, op, showAuthor: showAuthor);
          return current() && ok;
        } finally {
          lease.release();
        }
      });
      return live() && result;
    } catch (_) {
      return false;
    }
  }
}

final class _FeatureTurn implements FeatureAccess {
  final _ScopedPrivateData _ownerData;
  @override
  final ChatSession session;
  final int _epoch;
  final bool Function() _valid;

  _FeatureTurn(this._ownerData, this.session, this._epoch, this._valid);

  bool _current(ChatSession owner) {
    bool bound() => identical(owner, session) &&
        identical(_ownerData._session, session) &&
        identical(session.transport, _ownerData) &&
        identical(session.gate, _ownerData._gate) &&
        !_ownerData._unavailable && session.epoch == _epoch;
    try {
      return bound() && _valid() && bound() && session.open && bound() &&
          _valid() && bound();
    } catch (_) {
      return false;
    }
  }

  @override
  T? project<T extends Object>(ChatSession owner, T? Function() read) {
    try {
      if (!_current(owner)) return null;
      final value = read();
      return _current(owner) ? value : null;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<T> run<T>(ChatSession owner, Future<T> Function() work) async {
    try {
      if (!_current(owner)) throw FeatureIssue.denied;
      final result = await session.withSession((stamp) async {
        void check() {
          if (!_current(owner) || !stamp.valid ||
              stamp.generation != _ownerData._store.generation ||
              !_current(owner)) throw FeatureIssue.denied;
        }

        check();
        final value = await _ownerData._run<T>(stamp, () async {
          check();
          final value = await work();
          check();
          return value;
        });
        check();
        return (value: value);
      });
      if (result == null || !_current(owner)) throw FeatureIssue.denied;
      return result.value;
    } catch (error) {
      if (!_current(owner)) throw FeatureIssue.denied;
      if (error is FeatureIssue) throw error;
      throw FeatureIssue.unavailable;
    }
  }
}
