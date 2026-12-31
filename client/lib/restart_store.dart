// N1 lib/restart_store.dart
import 'dart:async' show TimeoutException;

import 'installed.dart' show ControlEvent;
import 'restart/controller.dart' show Pending, Receipt, RestartVault;
import 'restart_host.dart' show RestartSnapshot;
import 'restart_reconnect.dart'
    show
        R2Committed,
        R2Eligible,
        R2Fence,
        R2Head,
        R2Outcome,
        R2ProtectedRestart,
        R2StopDecision;

// Capability nội bộ, không tuần tự hóa, không xuất qua giao thức.
enum R2VaultScope { binding, recovery }

typedef R2VaultImage = ({
  Object ticket,
  RestartVault vault,
  R2VaultScope scope,
  RestartSnapshot state,
  Pending? pin,
  bool locked,
});

typedef R2VaultObservation = ({
  R2VaultImage expected,
  R2Outcome? outcome,
});

typedef R2VaultReservation = ({
  R2VaultImage after,
  Object permit,
});

typedef R2VaultDelivery = ({
  R2VaultImage expected,
  R2VaultImage after,
  R2Outcome? outcome,
});

// Chỉ nguồn bảo vệ cấp một capability riêng cho mỗi ticket.
// Mọi phép đọc đồng bộ có giới hạn, không phát sự kiện, không tái nhập.
// Nguồn kiểm quyền, phiên, đời, scope, vault và toàn bộ expected dưới
// cùng khóa tại điểm dùng; revision không tái sử dụng sau thay đổi.
// pin thuộc sổ độc lập của vault, không được dựng từ head.
// Lỗi hoặc trạng thái không rõ phải ném; không tự retry.
abstract interface class R2VaultCapability {
  bool live(Object ticket);

  // Đọc nguyên tử từ kho và sổ độc lập, kể cả khi head trống.
  R2VaultImage read(Object ticket);

  // Chứng thực chuyển tiếp do chính vault của binding cấp Pending
  // lần đầu từ ảnh trống; không nhận một head thay thế.
  bool issuedFrom(R2VaultImage expected, R2VaultImage current);

  // Lookup chỉ đọc. Nguồn ưu tiên biên nhận đã xác thực, sau đó
  // áp dụng Q022, R2.1 và R2.2 B; không phân loại từ giờ hoặc ACK.
  Future<R2VaultObservation> lookup(R2VaultImage expected, Pending pending);

  // CAS bền fresh -> dispatched + attempted, đồng thời tiêu quyền
  // lookup và cấp permit riêng đúng ticket, ảnh và authorization.
  // Cấm ở nguồn nếu scope là recovery.
  Future<R2VaultReservation> reserve(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
  );

  // Tiêu permit nguyên tử khi giao; không cấp lại kể cả mất kết quả.
  // Receiver kiểm lại quyền, chứng cứ, thứ tự khóa và PIN tại commit.
  // Cấm ở nguồn nếu scope là recovery.
  Future<R2VaultDelivery> dispatch(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  );

  // CAS bền đúng quyết định đã xác thực, khóa đúng máy/cài đặt,
  // hoặc xác nhận cùng terminal đã lưu. Không ghi đè biên nhận.
  Future<R2VaultImage> terminate(
    R2VaultImage expected,
    Pending pending,
    R2StopDecision decision,
  );

  // Chỉ recovery. Xác minh lại biên nhận bền và khóa; cài trống
  // cùng xác nhận đúng lệnh trong một giao dịch, hoặc xác nhận
  // chính giao dịch đó đã hoàn tất. Không cấp quyền đọc.
  Future<R2VaultImage> settle(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  );

  // Chỉ nhận sự kiện đã xác thực cho ticket này.
  void control(Object ticket, ControlEvent event);

  // Thu hồi đồng bộ đúng ticket, kể cả giao dịch đang chờ.
  // Nguồn tuyến tính hóa thu hồi với giao dịch và báo ended một lần.
  void close(Object ticket);
}

bool _samePending(Pending? a, Pending? b) {
  if (a == null || b == null) return a == null && b == null;
  return a.install == b.install &&
      a.operation == b.operation &&
      a.origin == b.origin &&
      a.oldAccount == b.oldAccount &&
      a.device == b.device &&
      a.generation == b.generation &&
      a.pinEpoch == b.pinEpoch;
}

bool _sameState(RestartSnapshot a, RestartSnapshot b) =>
    identical(a.session, b.session) &&
    identical(a.revision, b.revision) &&
    a.installation == b.installation &&
    _samePending(a.pending, b.pending) &&
    a.fence == b.fence &&
    a.attempted == b.attempted;

bool _sameImage(R2VaultImage a, R2VaultImage b) =>
    identical(a.ticket, b.ticket) &&
    identical(a.vault, b.vault) &&
    a.scope == b.scope &&
    _sameState(a.state, b.state) &&
    _samePending(a.pin, b.pin) &&
    a.locked == b.locked;

bool _validReceipt(Pending p, Receipt r) =>
    r.operation == p.operation &&
    r.device == p.device &&
    r.generation == p.generation + 1 &&
    r.account.isNotEmpty &&
    r.account != p.oldAccount &&
    r.cutoverSeq > 0 &&
    r.receipt.isNotEmpty;

// Điểm ghép nội bộ không export qua ứng dụng, UI hoặc giao thức mạng.
// Chỉ authority của đúng ticket cấp capability; scope không phải quyền tự khai.
R2ProtectedRestart bindRestartStore(
  R2VaultCapability source,
  Object ticket,
  RestartVault vault,
  RestartSnapshot expected,
  Duration limit,
) => _RestartStore._(source, ticket, vault, R2VaultScope.binding, expected, limit);

R2ProtectedRestart recoverRestartStore(
  R2VaultCapability source,
  Object ticket,
  RestartVault vault,
  RestartSnapshot expected,
  Duration limit,
) => _RestartStore._(source, ticket, vault, R2VaultScope.recovery, expected, limit);

final class _RestartStore implements R2ProtectedRestart {
  final R2VaultCapability _source;
  final Object _ticket;
  final RestartVault _vault;
  final R2VaultScope _scope;
  final RestartSnapshot _initial;
  final Duration _limit;

  // Chỉ giữ ảnh kỳ vọng và quyền tạm thời, không thay chốt bền.
  late R2VaultImage _expected;
  bool _closed = false;
  bool _busy = false;
  bool _reading = false;
  bool _lookupSpent = false;
  int _serial = 0;

  R2Outcome? _observed;
  R2Eligible? _reserved;
  Object? _permit;

  _RestartStore._(
    this._source,
    this._ticket,
    this._vault,
    this._scope,
    this._initial,
    this._limit,
  ) {
    try {
      if (_limit <= Duration.zero || _initial.installation.isEmpty) {
        _deny();
      }
      final image = _read();
      if (!_sameState(image.state, _initial) || image.locked) _deny();
      final s = image.state;
      if (_scope == R2VaultScope.binding) {
        if (s.attempted ||
            (s.pending != null && s.fence != R2Fence.fresh)) {
          _deny();
        }
      } else {
        if (s.pending == null ||
            image.pin == null ||
            (!s.attempted && s.fence != R2Fence.dispatched) ||
            s.fence == R2Fence.terminal) {
          _deny();
        }
      }
      _expected = image;
    } catch (_) {
      close();
      rethrow;
    }
  }

  Never _deny() => throw StateError('R2 vault unavailable');

  @override
  String get installation => _initial.installation;

  @override
  bool get live {
    if (_closed || _reading) return false;
    _reading = true;
    try {
      return _source.live(_ticket) && !_closed;
    } catch (_) {
      return false;
    } finally {
      _reading = false;
    }
  }

  void _check(int serial) {
    if (_closed || serial != _serial || !live || serial != _serial) {
      _deny();
    }
  }

  void _validate(R2VaultImage image) {
    final s = image.state;
    final p = s.pending;
    if (!identical(image.ticket, _ticket) ||
        !identical(image.vault, _vault) ||
        image.scope != _scope ||
        !identical(s.session, _initial.session) ||
        s.installation != installation ||
        _vault.installation != installation) {
      _deny();
    }

    if (p == null) {
      if (s.fence != null ||
          s.attempted ||
          image.pin != null ||
          image.locked) {
        _deny();
      }
      return;
    }

    if (!p.matches(installation) ||
        s.fence == null ||
        (image.pin != null && !_samePending(p, image.pin)) ||
        (_scope == R2VaultScope.recovery && image.pin == null) ||
        (s.fence == R2Fence.dispatched && !s.attempted) ||
        (s.fence == R2Fence.terminal) != image.locked) {
      _deny();
    }
  }

  R2VaultImage _read() {
    if (_closed || _reading) _deny();
    final serial = _serial;
    _reading = true;
    try {
      if (!_source.live(_ticket) || _closed) _deny();
      final image = _source.read(_ticket);
      _validate(image);
      if (_closed ||
          serial != _serial ||
          !_source.live(_ticket) ||
          _closed ||
          serial != _serial) {
        _deny();
      }
      return image;
    } finally {
      _reading = false;
    }
  }

  R2VaultImage _current({bool allowIssue = false}) {
    final before = _expected;
    final now = _read();
    if (_sameImage(before, now)) return now;

    // Chỉ vault được ghim lần cấp đầu. Không tự nhận revision mới
    // từ một lần đọc head hoặc từ kết quả mạng.
    final a = before.state;
    final b = now.state;
    if (!allowIssue ||
        _scope != R2VaultScope.binding ||
        before.pin != null ||
        before.locked ||
        a.attempted ||
        now.pin == null ||
        now.locked ||
        b.attempted ||
        b.fence != R2Fence.fresh ||
        identical(a.revision, b.revision) ||
        (a.pending != null && !_samePending(a.pending, b.pending)) ||
        _observed != null ||
        _reserved != null ||
        _permit != null) {
      _deny();
    }

    if (_reading) _deny();
    _reading = true;
    try {
      if (!_source.issuedFrom(before, now) || _closed) _deny();
    } finally {
      _reading = false;
    }

    final checked = _read();
    if (!_sameImage(now, checked)) _deny();
    _expected = checked;
    return checked;
  }

  R2VaultImage _command(Pending p) {
    final image = _current();
    if (!p.matches(installation) ||
        !_samePending(p, image.pin) ||
        !_samePending(p, image.state.pending) ||
        image.locked ||
        image.state.fence == R2Fence.terminal) {
      _deny();
    }
    return image;
  }

  Pending? _pin(R2VaultScope scope) {
    if (_scope != scope || _closed || _busy || _reading) return null;
    _busy = true;
    try {
      return _current(allowIssue: scope == R2VaultScope.binding).pin;
    } catch (_) {
      close();
      return null;
    } finally {
      _busy = false;
    }
  }

  @override
  Pending? get issued => _pin(R2VaultScope.binding);

  @override
  Pending? get recoveryPin => _pin(R2VaultScope.recovery);

  Future<T> _one<T>(Future<T> Function(int) action) async {
    if (_closed || _busy || _reading) _deny();
    _busy = true;
    final serial = ++_serial;
    try {
      _check(serial);
      final result = await action(serial).timeout(
        _limit,
        onTimeout: () {
          close();
          throw TimeoutException('R2 vault timeout');
        },
      );
      _check(serial);
      return result;
    } catch (_) {
      close();
      rethrow;
    } finally {
      _busy = false;
    }
  }

  R2Head? _head(R2VaultImage image) {
    final p = image.state.pending;
    if (p == null) return null;
    return (pending: p, fence: image.state.fence!);
  }

  @override
  Future<R2Head?> head() => _one((serial) async {
    final image = _current();
    _check(serial);
    return _head(image);
  });

  void _outcome(Pending p, R2Outcome? result) {
    if (result == null) return;
    if (!_samePending(p, result.pending)) _deny();
    if (result is R2Committed && !_validReceipt(p, result.receipt)) {
      _deny();
    }
  }

  void _acceptAfter(int serial, R2VaultImage after) {
    _check(serial);
    _validate(after);
    final stored = _read();
    if (!_sameImage(after, stored)) _deny();
    _check(serial);
    _expected = stored;
  }

  @override
  Future<R2Outcome?> lookup(Pending pending) => _one((serial) async {
    if (_lookupSpent || _observed != null || _reserved != null || _permit != null) {
      _deny();
    }
    final before = _command(pending);
    _check(serial);
    _lookupSpent = true;
    final result = await _source.lookup(before, pending);
    _check(serial);
    if (!_sameImage(before, result.expected) ||
        !_sameImage(before, _command(pending))) {
      _deny();
    }

    final outcome = result.outcome;
    _outcome(pending, outcome);
    _check(serial);
    if (outcome is R2Eligible &&
        (_scope != R2VaultScope.binding ||
            before.state.fence != R2Fence.fresh ||
            before.state.attempted)) {
      return null;
    }
    _observed = outcome;
    return outcome;
  });

  @override
  Future<R2Head?> reserve(
    Pending pending,
    R2Eligible authorization,
  ) => _one((serial) async {
    if (_scope != R2VaultScope.binding ||
        !identical(_observed, authorization) ||
        _reserved != null ||
        _permit != null) {
      _deny();
    }

    final before = _command(pending);
    if (before.state.fence != R2Fence.fresh ||
        before.state.attempted ||
        !_samePending(pending, authorization.pending)) {
      _deny();
    }

    _observed = null;
    _check(serial);
    final result = await _source.reserve(before, pending, authorization);
    _check(serial);
    final after = result.after;
    if (identical(before.state.revision, after.state.revision) ||
        after.state.fence != R2Fence.dispatched ||
        !after.state.attempted ||
        after.locked ||
        !_samePending(pending, after.state.pending) ||
        !_samePending(pending, after.pin)) {
      _deny();
    }

    _acceptAfter(serial, after);
    _reserved = authorization;
    _permit = result.permit;
    return _head(after);
  });

  @override
  Future<R2Outcome?> dispatch(
    Pending pending,
    R2Eligible authorization,
  ) => _one((serial) async {
    final permit = _permit;
    if (_scope != R2VaultScope.binding ||
        permit == null ||
        !identical(_reserved, authorization) ||
        !_samePending(pending, authorization.pending)) {
      _deny();
    }

    final before = _command(pending);
    if (before.state.fence != R2Fence.dispatched ||
        !before.state.attempted) {
      _deny();
    }

    // Bỏ quyền tạm trước khi giao; không phục hồi sau ngoại lệ.
    _permit = null;
    _reserved = null;
    _check(serial);
    final result = await _source.dispatch(
      before,
      pending,
      authorization,
      permit,
    );
    _check(serial);

    final after = result.after;
    if (!_sameImage(before, result.expected) ||
        after.state.fence != R2Fence.dispatched ||
        !after.state.attempted ||
        after.locked ||
        !_samePending(pending, after.state.pending) ||
        !_samePending(pending, after.pin)) {
      _deny();
    }

    final outcome = result.outcome;
    _outcome(pending, outcome);
    if (outcome is R2Eligible) _deny();
    _acceptAfter(serial, after);
    _observed = outcome;
    return outcome;
  });

  @override
  Future<R2Head?> terminate(
    Pending pending,
    R2StopDecision decision,
  ) => _one((serial) async {
    if (!identical(_observed, decision) ||
        !_samePending(pending, decision.pending) ||
        _reserved != null ||
        _permit != null) {
      _deny();
    }

    final before = _command(pending);
    _observed = null;
    _check(serial);
    final after = await _source.terminate(before, pending, decision);
    _check(serial);
    if (identical(before.state.revision, after.state.revision) ||
        after.state.fence != R2Fence.terminal ||
        !after.locked ||
        (before.state.attempted && !after.state.attempted) ||
        !_samePending(pending, after.state.pending) ||
        !_samePending(pending, after.pin)) {
      _deny();
    }

    _acceptAfter(serial, after);
    return _head(after);
  });

  @override
  Future<bool> settleCommitted(
    Pending pending,
    Receipt receipt,
  ) => _one((serial) async {
    final observed = _observed;
    if (_scope != R2VaultScope.recovery ||
        observed is! R2Committed ||
        !identical(observed.receipt, receipt) ||
        !_samePending(pending, observed.pending) ||
        !_validReceipt(pending, receipt) ||
        _reserved != null ||
        _permit != null) {
      _deny();
    }

    final before = _command(pending);
    if (!before.state.attempted &&
        before.state.fence != R2Fence.dispatched) {
      _deny();
    }

    _observed = null;
    _check(serial);
    final after = await _source.settle(before, pending, receipt);
    _check(serial);
    if (identical(before.state.revision, after.state.revision) ||
        after.state.pending != null ||
        after.state.fence != null ||
        after.state.attempted ||
        after.pin != null ||
        after.locked) {
      _deny();
    }

    _acceptAfter(serial, after);
    return true;
  });

  @override
  void control(ControlEvent event) {
    if (_closed || _scope != R2VaultScope.binding) return;
    if (_reading) {
      close();
      return;
    }
    _reading = true;
    try {
      if (!_source.live(_ticket) || _closed) _deny();
      _source.control(_ticket, event);
    } catch (_) {
      close();
      rethrow;
    } finally {
      _reading = false;
    }
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    ++_serial;
    _observed = null;
    _reserved = null;
    _permit = null;
    _source.close(_ticket);
  }
}
