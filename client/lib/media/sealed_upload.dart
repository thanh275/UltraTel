import 'controller.dart';
import 'selection_proof.dart';
import 'part_sequence.dart';

// Native capabilities are opaque, scoped and never reused. Transfers enforce
// the live binding throughout, including the source grant for a rebind.
abstract interface class UploadDevice {
  bool current(Prepared item, String room, String operation, {String? source});
  Future<String> capture({required bool video});
  Future<EncodingProof> encode(Selection input, String room, String operation);
  Future<PartProof> put(Prepared item, Permit permit, int offset, int bytes);
  // Return a verified immutable inventory handle for this exact ciphertext.
  Future<String> inventory(Prepared item);
  // Release only this capability and its dependents.
  void release(String handle);
  // Synchronously retire all prior capabilities and pending work.
  void cancel();
}

final class _Upload {
  final Prepared item;
  final String room, operation;
  final PartSequence parts;
  bool busy = false, inventoried = false;
  _Upload(this.item, this.room, this.operation) : parts = PartSequence(item);
}

final class SealedUpload implements MediaPort {
  final UploadDevice _device;
  final _uploads = <String, _Upload>{};
  int _epoch = 0;
  bool _cancelling = false;

  SealedUpload(this._device);

  bool _live(int epoch) => !_cancelling && epoch == _epoch;

  void _discard(String handle) {
    if (handle.isNotEmpty && !_uploads.containsKey(handle)) {
      _device.release(handle);
    }
  }

  @override
  Future<String> capture({required bool video, required bool saveToGallery}) async {
    if (_cancelling || saveToGallery) throw StateError('Private capture only');
    final epoch = _epoch;
    final handle = await _device.capture(video: video);
    if (!_live(epoch) || handle.trim().isEmpty) {
      _discard(handle);
      throw StateError('Invalid capture');
    }
    return handle;
  }

  @override
  Future<Prepared> seal(Selection source, String room, String operation) async {
    final epoch = _epoch;
    if (_cancelling || room.trim().isEmpty || operation.trim().isEmpty) {
      throw StateError('Invalid upload binding');
    }
    final frozen = freezeSelection(source);
    if (!_live(epoch)) throw StateError('Upload cancelled');
    final proof = await _device.encode(frozen, room, operation);
    final item = proof.output;
    try {
      if (!_live(epoch) || !matchesEncoding(proof, frozen) ||
          _uploads.containsKey(item.envelope) ||
          !_device.current(item, room, operation) || !_live(epoch) ||
          _uploads.containsKey(item.envelope)) {
        throw StateError('Invalid encoding');
      }
      _uploads[item.envelope] = _Upload(item, room, operation);
      return item;
    } catch (_) {
      _discard(item.envelope);
      rethrow;
    }
  }

  @override
  bool permits(Prepared item, String room, String operation, {String? source}) {
    final epoch = _epoch;
    if (_cancelling || room.trim().isEmpty || operation.trim().isEmpty ||
        item.object.trim().isEmpty || item.envelope.trim().isEmpty ||
        item.object == item.envelope) return false;
    final upload = _uploads[item.envelope];
    if (source != null) {
      return source.trim().isNotEmpty && upload == null &&
          _device.current(item, room, operation, source: source) &&
          _live(epoch) && !_uploads.containsKey(item.envelope);
    }
    return upload != null && identical(upload.item, item) &&
        upload.room == room && upload.operation == operation &&
        _device.current(item, room, operation) && _live(epoch) &&
        identical(_uploads[item.envelope], upload);
  }

  _Upload _claim(Prepared item) {
    final upload = _uploads[item.envelope];
    if (_cancelling || upload == null || !identical(upload.item, item) ||
        upload.busy || upload.inventoried) {
      throw StateError('Upload unavailable');
    }
    upload.busy = true;
    return upload;
  }

  bool _current(_Upload upload) =>
      identical(_uploads[upload.item.envelope], upload) &&
      permits(upload.item, upload.room, upload.operation);

  void _retire(_Upload upload) {
    if (identical(_uploads[upload.item.envelope], upload)) {
      release(upload.item.envelope);
    }
  }

  @override
  Future<void> put(Prepared item, Permit permit, int offset, int bytes) async {
    final upload = _claim(item);
    try {
      if (!_current(upload)) throw StateError('Upload revoked');
      await upload.parts.put(permit, offset, bytes, () => _current(upload),
          () => _device.put(item, permit, offset, bytes));
      if (!_current(upload)) throw StateError('Upload revoked');
    } catch (_) {
      _retire(upload);
      rethrow;
    } finally {
      upload.busy = false;
    }
  }

  @override
  Future<String> inventory(Prepared item) async {
    final upload = _claim(item);
    try {
      if (!upload.parts.complete || !_current(upload)) {
        throw StateError('Upload incomplete or revoked');
      }
      upload.inventoried = true;
      final handle = await _device.inventory(item);
      var accepted = false;
      try {
        if (!_current(upload) || handle.trim().isEmpty ||
            handle == item.object || handle == item.envelope) {
          throw StateError('Invalid inventory');
        }
        accepted = true;
        return handle;
      } finally {
        if (!accepted && handle != item.envelope && handle != item.object) {
          _discard(handle);
        }
      }
    } catch (_) {
      _retire(upload);
      rethrow;
    } finally {
      upload.busy = false;
    }
  }

  @override
  void release(String handle) {
    if (_cancelling || handle.isEmpty) return;
    _uploads.remove(handle)?.parts.cancel();
    _device.release(handle);
  }

  @override
  void cancel() {
    if (_cancelling) return;
    _cancelling = true;
    ++_epoch;
    try {
      for (final upload in _uploads.values) {
        upload.parts.cancel();
      }
      _uploads.clear();
      _device.cancel();
    } finally {
      _cancelling = false;
    }
  }
}
