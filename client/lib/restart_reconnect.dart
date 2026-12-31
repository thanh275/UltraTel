// Cổng Dart nội bộ cho host tin cậy, không xuất trên giao thức mạng.
import 'installed.dart' show ControlEvent;
import 'restart/controller.dart' show Pending, Receipt, RestartTransport;

// Chỉ nguồn bảo vệ được tạo kết quả sau khi kiểm quyền và toàn bộ
// định danh lệnh. Không suy diễn trạng thái từ lỗi hoặc thiếu phản hồi.
sealed class R2Outcome {
  final Pending pending;
  const R2Outcome(this.pending);
}

final class R2Committed extends R2Outcome {
  final Receipt receipt;
  const R2Committed(super.pending, this.receipt);
}

// Chưa cam kết, đủ chứng cứ thực thi theo Q022 và R2.2.
// Không được cấp nếu thứ tự khóa chưa xác định.
final class R2Eligible extends R2Outcome {
  const R2Eligible(super.pending);
}

// Chưa cam kết, khóa từ xa đúng máy, chưa rõ thứ tự.
sealed class R2StopDecision extends R2Outcome {
  const R2StopDecision(super.pending);
}

final class R2LockUnknown extends R2StopDecision {
  const R2LockUnknown(super.pending);
}

final class R2Terminal extends R2StopDecision {
  const R2Terminal(super.pending);
}

enum R2Fence { fresh, dispatched, terminal }

typedef R2Head = ({Pending pending, R2Fence fence});

// Một capability riêng cho mỗi binding, cùng kho với Components.vault.
// Mọi thao tác kiểm quyền, đời binding và head tại điểm tuyến tính hóa.
// Không dùng trạng thái trong tiến trình thay cho chốt bền.
// Nguồn phải giới hạn thời gian chờ; lỗi không có nghĩa là chưa ghi.
abstract interface class R2ProtectedRestart {
  // Kiểm đồng bộ, không phát sự kiện, không tái nhập.
  bool get live;
  String get installation;

  // Ghim lần cấp cho GuardedVault._issued, KHÔNG phải con trỏ head.
  // Chỉ vault của cùng binding được ghim khi cấp Pending lần đầu.
  // Không thay thế trước khi kết thúc lệnh; mất ghim thì trả null.
  // Mọi lookup, reserve, dispatch, terminate phải so khớp nguyên tử
  // cả bảy trường với bản ghim và head hiện hành tại điểm dùng.
  Pending? get issued;

  // Trả head thật; null chỉ khi đã đọc thành công và kho trống.
  // Lỗi phải ném ngoại lệ, không dùng null khi trạng thái chưa rõ.
  // Chốt thuộc toàn bộ định danh lệnh, tồn tại qua rebind và restart.
  Future<R2Head?> head();

  // Terminal là kết thúc đã được xác thực ở đầu nhận, không phải ACK.
  // Chỉ tra cứu, không thực thi. Kiểm quyền trước khi tra.
  // Biên nhận đã cam kết được ưu tiên trước phân loại lệnh chưa xử lý.
  Future<R2Outcome?> lookup(Pending pending);

  // CAS bền fresh -> dispatched trên đúng head, không cấp lại.
  // Chỉ trả head sau khi xác nhận ghi bền và quyền phát còn hiệu lực.
  Future<R2Head?> reserve(Pending pending, R2Eligible authorization);

  // Đầu nhận xác thực lại quyền, chứng cứ, thứ tự khóa và PIN tại
  // commit; một hiệu ứng cho một định danh. Không tự retry.
  Future<R2Outcome?> dispatch(Pending pending, R2Eligible authorization);

  // CAS bền cùng head chưa cam kết -> terminal hoặc đọc lại đúng
  // terminal đã lưu cho quyết định này, đồng thời lưu khóa
  // đúng cài đặt/máy. Không xóa head thay thế, không cấp quyền đọc.
  // Terminal không được trở lại fresh, kể cả sau khi bind lại.
  Future<R2Head?> terminate(Pending pending, R2StopDecision decision);

  // Chỉ cho capability đối soát trước bind, không phải quyền phát.
  // Lấy bản ghim bền theo cài đặt và toàn bộ định danh lệnh đang dở,
  // độc lập với head; KHÔNG xóa attempted hay lấy từ bản sao lưu.
  Pending? get recoveryPin;

  // Xác minh lại quyền, khóa, biên nhận bền, cài đặt và đúng head.
  // Cùng giao dịch cài trạng thái mới trống + xác nhận đúng lệnh,
  // hoặc xác nhận đã cài đúng trước đó. Không tự mở stamp hay lịch sử.
  // Phải đọc lại trước khi trả true. Không nhận chỉ ACK/hàng đợi.
  Future<bool> settleCommitted(Pending pending, Receipt receipt);

  // Chỉ chuyển sự kiện đã xác thực cho chính binding này.
  void control(ControlEvent event);

  // Hủy đồng bộ binding này và báo ended; không tác động binding mới.
  void close();
}

final class R2RestartReconnect implements RestartTransport {
  final R2ProtectedRestart _source;
  final String _installation;
  bool _busy = false;
  bool _ended = false;
  int _serial = 0;

  final Duration _limit;
  R2RestartReconnect(this._source, this._limit)
      : _installation = _source.installation {
    if (_limit <= Duration.zero) throw ArgumentError('restart timeout');
  }

  bool _current(int ticket) =>
      !_ended &&
      _busy &&
      ticket == _serial &&
      _installation.isNotEmpty &&
      _source.live &&
      _source.installation == _installation &&
      !_ended &&
      ticket == _serial;

  bool _same(Pending p, Pending q) =>
      p.matches(_installation) &&
      q.matches(_installation) &&
      p.install == q.install &&
      p.origin == q.origin &&
      p.oldAccount == q.oldAccount &&
      p.generation == q.generation &&
      p.device == q.device &&
      p.operation == q.operation &&
      p.pinEpoch == q.pinEpoch;

  bool _request(
    Pending p,
    String operation,
    Map<String, Object> body,
    String id,
  ) =>
      p.matches(_installation) &&
      operation == 'restartAccount' &&
      id == p.operation &&
      body.length == 3 &&
      body['operation_id'] == p.operation &&
      body['generation'] is int &&
      body['generation'] == p.generation &&
      body['protected_authorization'] == p.origin &&
      p.operation.runes.length <= 256 &&
      p.origin.runes.length <= 8192;

  bool _receipt(Pending p, Receipt r) =>
      r.operation == p.operation &&
      r.device == p.device &&
      r.generation == p.generation + 1 &&
      r.account.isNotEmpty &&
      r.account != p.oldAccount &&
      r.cutoverSeq > 0 &&
      r.receipt.isNotEmpty;

  void _close({bool remote = false}) {
    if (_ended) return;
    _ended = true;
    ++_serial;
    try {
      if (remote && _source.live) {
        _source.control(ControlEvent.remote);
      }
    } finally {
      _source.close();
    }
  }

  Future<Receipt?> _finish(
    int ticket,
    Pending p,
    R2Outcome? result,
  ) async {
    if (!_current(ticket) ||
        result == null ||
        !_same(p, result.pending)) {
      return null;
    }

    if (result is R2StopDecision) {
      if (!_current(ticket)) return null;
      final saved = await _source.terminate(p, result).timeout(_limit);
      if (!_current(ticket) ||
          saved == null ||
          saved.fence != R2Fence.terminal ||
          !_same(p, saved.pending)) {
        return null;
      }
      if (_current(ticket)) _close(remote: true);
      return null;
    }

    if (result is! R2Committed || !_receipt(p, result.receipt)) {
      return null;
    }

    final head = await _source.head().timeout(_limit);
    if (!_current(ticket) ||
        head == null ||
        head.fence == R2Fence.terminal ||
        !_same(p, head.pending)) {
      return null;
    }
    return _current(ticket) ? result.receipt : null;
  }

  // Đường riêng bắt buộc cho factory khi có lệnh dở đã đánh dấu.
  // Chạy trước khi tạo Components, bằng capability riêng không thể phát.
  // false: giữ chặn, kể cả terminal khóa máy; không cấp binding mới.
  // true: chỉ được tạo binding MỚI sau khi kiểm quyền và đọc lại kho.
  // Không bỏ chốt attempted ở factory, không tái dùng binding đối soát.
  Future<bool> recoverBeforeBind() async {
    if (_ended || _busy) return false;
    _busy = true;
    final ticket = ++_serial;
    try {
      if (!_current(ticket)) return false;
      final p = _source.recoveryPin;
      if (p == null || !p.matches(_installation) || !_current(ticket)) {
        return false;
      }
      final head = await _source.head().timeout(_limit);
      if (!_current(ticket) || head == null || !_same(p, head.pending)) {
        return false;
      }
      if (head.fence == R2Fence.terminal) {
        _close(remote: true);
        return false;
      }
      final result = await _source.lookup(p).timeout(_limit);
      if (!_current(ticket)) return false;
      final receipt = await _finish(ticket, p, result);
      if (!_current(ticket) || receipt == null) return false;
      final settled = await _source.settleCommitted(p, receipt).timeout(_limit);
      if (!settled || !_current(ticket)) return false;
      final left = await _source.head().timeout(_limit);
      return _current(ticket) && left == null &&
          _source.recoveryPin == null && _current(ticket);
    } catch (_) {
      return false;
    } finally {
      try {
        _close();
      } finally {
        _busy = false;
      }
    }
  }

  @override
  Future<Receipt?> commit(
    String operation,
    Map<String, Object> body,
    String id,
  ) async {
    if (_ended || _busy) return null;
    _busy = true;
    final ticket = ++_serial;
    var handedOff = false;
    try {
      if (!_current(ticket)) return null;
      final p = _source.issued;
      if (p == null || !p.matches(_installation) || !_current(ticket)) {
        return null;
      }
      final head = await _source.head().timeout(_limit);
      if (!_current(ticket) || head == null || !_same(p, head.pending)) {
        return null;
      }
      if (!_request(p, operation, body, id) || !_current(ticket)) {
        return null;
      }

      if (head.fence == R2Fence.terminal) {
        _close(remote: true);
        return null;
      }

      final observed = await _source.lookup(p).timeout(_limit);
      if (!_current(ticket) ||
          observed == null ||
          !_same(p, observed.pending)) {
        return null;
      }

      R2Outcome? result = observed;
      if (observed is R2Eligible) {
        // Mất phản hồi không khôi phục quyền phát.
        if (head.fence != R2Fence.fresh || !_current(ticket)) {
          return null;
        }
        final reserved = await _source.reserve(p, observed).timeout(_limit);
        if (!_current(ticket) ||
            reserved == null ||
            reserved.fence != R2Fence.dispatched ||
            !_same(p, reserved.pending)) {
          return null;
        }
        if (!_current(ticket)) return null;
        result = await _source.dispatch(p, observed).timeout(_limit);
        if (!_current(ticket)) return null;
      }

      final receipt = await _finish(ticket, p, result);
      if (receipt == null || !_current(ticket)) return null;
      handedOff = true;
      return receipt;
    } catch (_) {
      return null;
    } finally {
      try {
        if (!handedOff && !_ended) _close();
      } finally {
        _busy = false;
      }
    }
  }
}
