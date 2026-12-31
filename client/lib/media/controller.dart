import '../chat/session.dart';
import '../quota/controller.dart';

// @F1a
enum Quality { standard, hd, low, medium, full, original }

enum Tool { crop, rotate, flip, draw, text, emoji, blur, caption }

final class Edit {
  final Tool tool;
  final String handle;
  const Edit(this.tool, this.handle);
}

final class Editor {
  final String original;
  Editor(this.original);
  final List<Edit> _history = [], _future = [];
  void edit(Edit step) {
    if (step.handle.isEmpty || original.isEmpty) return;
    _history.add(step);
    _future.clear();
  }

  bool get canUndo => _history.isNotEmpty;
  bool get canRedo => _future.isNotEmpty;

  void undo() {
    if (_history.isNotEmpty) _future.add(_history.removeLast());
  }

  void redo() {
    if (_future.isNotEmpty) _history.add(_future.removeLast());
  }

  List<Edit> preview() => List.unmodifiable(_history);
  void clear() {
    _history.clear();
    _future.clear();
  }
}

final class Selection {
  final String handle, kind;
  final Quality quality;
  final int height;
  final List<Edit> edits;
  const Selection(
    this.handle,
    this.kind,
    this.quality,
    this.height,
    this.edits,
  );
}

// @F1a F1b H2a
final class Prepared {
  final String object, envelope;
  final int bytes, cipherBytes, chunk;
  const Prepared(
    this.object,
    this.envelope,
    this.bytes,
    this.cipherBytes,
    this.chunk,
  );
}

final class Upload {
  final String object, deadline;
  const Upload(this.object, this.deadline);
}

final class Permit {
  final String permit, deadline;
  const Permit(this.permit, this.deadline);
}

final class Sent {
  final String receipt, reference;
  final int sequence;
  const Sent(this.receipt, this.reference, this.sequence);
}

abstract interface class MediaPort {
  // Handles only. The platform must bind the encrypted payload to the exact destination and never save captures to Photos.
  Future<String> capture({required bool video, required bool saveToGallery});
  Future<Prepared> seal(Selection source, String room, String operation);
  // Validate this exact binding, including the live source grant on a forward.
  // The adapter must revoke synchronously and enforce it during each transfer.
  bool permits(Prepared item, String room, String operation, {String? source});
  Future<void> put(Prepared item, Permit permit, int offset, int bytes);
  Future<String> inventory(Prepared item);
  void release(String handle);
  void cancel();
}

final class MediaController {
  final ChatSession session;
  final MediaPort port;
  final QuotaController quota;
  int _ticket = 0;
  bool _disposed = false, _cancelling = false;
  MediaController(this.session, this.port) : quota = QuotaController(session) {
    session.attach(cancel);
  }
  static const warning =
      'Chát lượng cao sẽ ảnh hưởng đến tốc độ gửi file và xem file. Vì mỗi lần xem file đều phải tải về.';
  Selection? prepare(
    String handle,
    String kind, {
    Quality? quality,
    int height = 0,
    bool acknowledged = false,
    Editor? editor,
  }) {
    final scope = _scope;
    if (!_active(scope) ||
        handle.isEmpty ||
        !const {'image', 'video', 'file', 'voice'}.contains(kind) ||
        editor != null && (kind != 'image' || editor.original != handle))
      return null;
    final q = quality ?? (kind == 'video' ? Quality.full : Quality.standard);
    if (q == Quality.original && !acknowledged) return null;
    if (kind == 'video') {
      if (height <= 0 || q == Quality.standard || q == Quality.hd) return null;
      final cap = switch (q) {
        Quality.low => 480,
        Quality.medium => 720,
        Quality.full => 1080,
        _ => height,
      };
      if (height > cap) height = cap;
    } else if (kind == 'image') {
      if (!const {Quality.standard, Quality.hd, Quality.original}.contains(q))
        return null;
    } else if (q != Quality.standard)
      return null;
    return Selection(handle, kind, q, height, editor?.preview() ?? const []);
  }

  Future<String?> capture(bool video) async {
    final scope = _scope;
    if (!_active(scope)) return null;
    try {
      final handle = await port.capture(video: video, saveToGallery: false);
      if (handle.isEmpty) return null;
      var accepted = false, failed = false;
      try {
        accepted = _active(scope);
        return accepted ? handle : null;
      } catch (_) {
        failed = true;
        rethrow;
      } finally {
        if (!accepted) _release(handle, scope, failed: failed);
      }
    } catch (_) {
      if (!_reportable(scope)) return null;
      rethrow;
    }
  }

  (int, int, bool Function()) get _scope =>
      (_ticket, session.epoch, session.gate.bindReadTurn());
  bool _same((int, int, bool Function()) scope) =>
      !_disposed && !_cancelling && scope.$1 == _ticket &&
      scope.$2 == session.epoch && scope.$3();
  bool _active((int, int, bool Function()) scope) {
    if (!_same(scope)) return false;
    try {
      return session.open && _same(scope);
    } catch (_) {
      if (!_same(scope)) return false;
      rethrow;
    }
  }

  // Capture before a picker, destination check or rebind yields control.
  bool Function() bindTurn() {
    final scope = _scope;
    return () => _active(scope);
  }

  Future<T?> _write<T extends Object>(String op, Map<String, Object> body,
      {required String id, required bool Function() current}) async {
    if (id.isEmpty || !current()) return null;
    final fields = Map<String, Object>.unmodifiable(body);
    final reply = await session.withSession<({T? value})>((stamp) async {
      if (!stamp.valid || !current()) return (value: null);
      return (value: await session.transport.request<T>(stamp, op, fields, id));
    });
    return current() ? reply?.value : null;
  }

  bool _reportable((int, int, bool Function()) scope) {
    try {
      return _active(scope);
    } catch (_) {
      return _same(scope);
    }
  }

  void _release(String handle, (int, int, bool Function()) scope, {bool failed = false}) {
    if (handle.isEmpty) return;
    try {
      port.release(handle);
    } catch (_) {
      if (!failed && _reportable(scope)) rethrow;
    }
  }

  void cancel() {
    ++_ticket;
    if (_cancelling) return;
    _cancelling = true;
    try {
      port.cancel();
    } finally {
      _cancelling = false;
    }
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    session.detach(cancel);
    cancel();
  }

  // Each item has a durable operation identity supplied by the caller. Retry uses exactly the same ordering and payloads.
  Future<List<Sent>> send(
    List<Selection> input,
    String room,
    int version,
    String id, {
    bool separate = false,
  }) async {
    final n = _scope;
    if (!_active(n)) return const [];
    try {
      final items = List<Selection>.unmodifiable(input);
      if (!_active(n) ||
          items.isEmpty ||
          id.isEmpty ||
          room.isEmpty ||
          version < 1)
        return const [];
    final album =
        !separate &&
        items.length > 1 &&
        items.every((s) => s.kind == 'image' || s.kind == 'video');
    final sent = <Sent>[];
    for (var i = 0; i < items.length; i++) {
      if (!_active(n)) return const [];
      final s = items[i];
      final op = '$id:$i';
      final f = await port.seal(s, room, op);
        var failed = false;
      try {
        if (!_active(n)) return const [];
        if (f.object.isEmpty || f.bytes <= 0 ||
            f.bytes > 2000000000 ||
            f.cipherBytes <= f.bytes ||
            f.chunk <= 0 ||
            f.envelope.isEmpty)
          break;
        final parts = 1 + (f.cipherBytes - 1) ~/ f.chunk;
        if (parts > 10000) break;
        bool current() => _active(n) && port.permits(f, room, op) && _same(n);
        if (!current()) break;
        final hold = await quota.reserve(f.object, s.kind, f.bytes, '$op:hold', current: current);
        if (!_active(n)) return const [];
        if (hold == null || hold.reservation.isEmpty || hold.deadline.isEmpty || !current()) break;
        final start = await _write<Upload>('beginObject', {
          'room': room,
          'kind': s.kind,
          'bytes': f.bytes,
          'cipherBytes': f.cipherBytes,
          'parts': parts,
          'reservation': hold.reservation,
        }, id: '$op:start', current: current);
        if (!_active(n)) return const [];
        if (start == null || start.object != f.object || start.deadline.isEmpty || !current()) break;
        var offset = 0;
        for (var j = 1; j <= parts; j++) {
          final size = (f.cipherBytes - offset).clamp(1, f.chunk).toInt();
          final permit = await _write<Permit>('signPart', {
            'object': f.object,
            'part': j,
            'offset': offset,
            'bytes': size,
          }, id: '$op:part:$j', current: current);
          if (!_active(n)) return const [];
          if (permit == null || permit.permit.isEmpty || permit.deadline.isEmpty || !current()) break;
          await port.put(f, permit, offset, size);
          if (!_active(n)) return const [];
          offset += size;
        }
        if (!_active(n)) return const [];
        if (offset != f.cipherBytes || !current()) break;
        final manifest = await port.inventory(f);
        if (!_active(n)) return const [];
        if (manifest.isEmpty) break;
        final finish = await _write<Object>('finishObject', {
          'object': f.object,
          'inventory': manifest,
        }, id: '$op:finish', current: current);
        if (!_active(n)) return const [];
        if (finish is! Map) break;
        final confirmed = Map<Object?, Object?>.of(finish);
        final revision = confirmed['version'];
        if (confirmed.length != 2 || confirmed['object'] != f.object ||
            revision is! int || revision < 1 || !current()) break;
        final receipt = await _publish(
          room,
          version,
          op,
          f,
          hold,
          album: album ? id : null,
          current: current,
        );
        if (!_active(n)) return const [];
        if (receipt == null) break;
        sent.add(receipt);
        } catch (_) {
          failed = true;
          rethrow;
        } finally {
          _release(f.envelope, n, failed: failed);
      }
    }
    return _active(n) ? List<Sent>.unmodifiable(sent) : const [];
    } catch (_) {
      if (!_reportable(n)) return const [];
      rethrow;
    }
  }

  // @F1b F1d
  Future<Sent?> _publish(
    String room,
    int version,
    String id,
    Prepared f,
    Reservation hold, {
    required bool Function() current,
    String? source,
    String? album,
  }) async {
    final scope = _scope;
    bool valid() => _active(scope) && current() && _same(scope);
    if (!valid() || room.isEmpty || version < 1 || f.object.isEmpty ||
        f.envelope.isEmpty || hold.reservation.isEmpty || hold.deadline.isEmpty) return null;
    try {
      final receipt = await _write<Sent>('publishAttachment', {
        'room': room,
        'version': version,
        'object': f.object,
        'reservation': hold.reservation,
        'envelope': f.envelope,
        if (source != null) 'source': source,
        if (album != null) 'album': album,
      }, id: id, current: valid);
      if (!valid() || receipt == null || receipt.receipt.isEmpty ||
          receipt.sequence < 1 || receipt.reference.isEmpty ||
          receipt.reference == source) return null;
      return receipt;
    } catch (_) {
      if (!_reportable(scope)) return null;
      rethrow;
    }
  }
  Future<Object?> library(
    String room,
    String category, {
    String? cursor,
  }) async {
    final scope = _scope;
    if (!_active(scope) || room.isEmpty ||
        !const {'visual', 'file', 'link', 'voice'}.contains(category))
      return null;
    try {
      final page = await session.submit<Object>('listMedia', {
        'room': room,
        'category': category,
        if (cursor != null) 'cursor': cursor,
      }, write: false);
      return _active(scope) ? page : null;
    } catch (_) {
      if (!_reportable(scope)) return null;
      rethrow;
    }
  }

  // Reserve and publish must belong to the same local operation, even when
  // cancellation did not invalidate the chat session itself.
  Future<Sent?> reuse(
    String source,
    String target,
    int version,
    String op,
    String kind,
    Prepared rebound, {
    required bool Function() origin,
  }) async {
    final scope = _scope;
    bool current() => _active(scope) && origin() && _same(scope) &&
        port.permits(rebound, target, op, source: source) && _same(scope);
    if (source.isEmpty || target.isEmpty || version <= 0 || op.isEmpty ||
        rebound.envelope.isEmpty || rebound.object.isEmpty || !current()) return null;
    try {
      final hold = await quota.reserve(
        rebound.object,
        kind,
        rebound.bytes,
        '$op:hold',
        current: current,
      );
      if (hold == null || hold.reservation.isEmpty || hold.deadline.isEmpty || !current()) return null;
      final sent = await _publish(target, version, op, rebound, hold,
          source: source, current: current);
      return current() ? sent : null;
    } catch (_) {
      if (!_reportable(scope)) return null;
      rethrow;
    }
  }
}
