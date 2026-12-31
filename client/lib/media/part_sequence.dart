import 'controller.dart';

final class PartProof {
  final String object;
  final int offset, bytes;
  final bool verified;
  final Permit permit;
  const PartProof(this.object, this.offset, this.bytes, this.verified, this.permit);
}

final class PartSequence {
  static const _maxSafe = 9007199254740991;
  final Prepared _item;
  int _next = 0;
  bool _live = true, _busy = false;

  PartSequence(Prepared item) : _item = item {
    if (item.object.isEmpty ||
        item.envelope.isEmpty ||
        item.bytes <= 0 ||
        item.bytes > 2000000000 ||
        item.cipherBytes <= item.bytes ||
        item.cipherBytes > _maxSafe ||
        item.chunk <= 0 ||
        item.chunk > _maxSafe ||
        (item.cipherBytes - 1) ~/ item.chunk >= 10000) {
      throw StateError('Invalid part layout');
    }
  }

  bool get complete => _live && _next == _item.cipherBytes;

  void cancel() => _live = false;

  Future<void> put(
    Permit permit,
    int offset,
    int bytes,
    bool Function() authorized,
    Future<PartProof> Function() send,
  ) async {
    if (!_live || _busy || complete) throw StateError('Sequence unavailable');
    final remaining = _item.cipherBytes - _next;
    final expected = remaining < _item.chunk ? remaining : _item.chunk;
    final deadline = DateTime.tryParse(permit.deadline);
    if (offset != _next ||
        bytes != expected ||
        permit.permit.isEmpty ||
        deadline == null ||
        !deadline.isUtc ||
        !deadline.isAfter(DateTime.now())) {
      throw StateError('Invalid part or permit');
    }
    _busy = true;
    try {
      if (!authorized() || !_live || !deadline.isAfter(DateTime.now())) {
        throw StateError('Part unauthorized');
      }
      final proof = await send();
      if (!_live ||
          !authorized() ||
          !_live ||
          !deadline.isAfter(DateTime.now()) ||
          offset != _next ||
          bytes != expected ||
          !proof.verified ||
          proof.object != _item.object ||
          proof.offset != offset ||
          proof.bytes != bytes ||
          !identical(proof.permit, permit)) {
        throw StateError('Invalid part proof');
      }
      _next += bytes;
    } catch (_) {
      cancel();
      throw StateError('Part transfer failed');
    } finally {
      _busy = false;
    }
  }
}
