// lib/protected_host.dart
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'mobile_installation.dart'
    show ProtectedMobileHost, enterProtectedMobile;
import 'runtime.dart' show Components;

// Capability nội bộ của launcher IP/AN, không lấy từ cấu hình công khai.
abstract interface class MobileProtectedSource {
  String get platform;
  String get environment;
  Uri get origin;

  // Xác minh catalog bằng pin độc lập; cam kết nguyên tử sàn bền,
  // định danh grant cùng revision và mốc UTC không lùi.
  CatalogReceipt? verifyAndCommit();

  // Đọc độc lập trạng thái đã cam kết và UTC tin cậy trong cùng
  // một snapshot. Không trả bản sao cache của verifyAndCommit().
  CatalogReceipt? readBack();

  // Đăng ký quyền sở hữu theo ticket trước khi cấp tài nguyên.
  // Kiểm lại receipt tại điểm cấp; mỗi lần cấp dùng Components mới.
  // device.close() và ngắt cuối phải gọi closed đồng bộ.
  Components acquire(
    Object ticket,
    CatalogReceipt receipt,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  );

  // Xác thực và tiêu thụ bằng chứng một lần, gắn với đúng ticket,
  // thiết bị và sự kiện; từ chối phát lại hoặc phiên đã đóng.
  bool consumeControl(Object ticket, ControlEvent event, Object proof);

  // Thu hồi đồng bộ toàn bộ tài nguyên của ticket, kể cả cấp dở.
  // Không đóng lại thiết bị đã đóng; không tác động ticket khác.
  void release(Object ticket);

  // Kiểm lại catalog, sàn, giờ và URL ngay tại biên OS.
  // Chỉ giao đúng chuỗi URL đã duyệt, không redirect hay dữ liệu phiên.
  Future<bool> handoffExact(CatalogReceipt receipt, String url);
}

bool _sameReceipt(CatalogReceipt a, CatalogReceipt b) =>
    a.grant == b.grant &&
    a.grant.address.toString() == b.grant.address.toString() &&
    a.origin == b.origin &&
    a.origin.toString() == b.origin.toString() &&
    a.environment == b.environment &&
    a.committedRevision == b.committedRevision &&
    a.notBefore == b.notBefore &&
    a.expires == b.expires;

Never _deny() => throw StateError('protected host unavailable');

final class _Lease {
  final Object ticket = Object();
  final void Function(ControlEvent) emit;
  final void Function() ended;

  bool ready = false;
  bool closed = false;
  bool released = false;
  bool dispatching = false;

  _Lease(this.emit, this.ended);
}

final class _Host implements ProtectedMobileHost {
  final MobileProtectedSource _source;

  @override
  final String platform;
  @override
  final String environment;
  @override
  final Uri origin;

  _Host(MobileProtectedSource source)
      : _source = source,
        platform = source.platform,
        environment = source.environment,
        origin = source.origin;

  final _used = Expando<bool>();
  CatalogReceipt? _accepted;
  DateTime? _lastUtc;
  int _floor = 0;
  int _generation = 0;
  _Lease? _active;

  bool _busy = false;
  bool _interrupted = false;
  bool _opening = false;
  bool _failed = false;

  bool _begin() {
    if (_failed) return false;
    if (_busy) {
      _interrupted = true;
      return false;
    }
    _busy = true;
    _interrupted = false;
    return true;
  }

  bool _observe(CatalogReceipt r) {
    final previous = _lastUtc;
    final now = r.trustedNow;
    final revision = r.committedRevision;
    final prior = _accepted;
    final g = r.grant;
    final u = g.address;

    if (revision > _floor) _floor = revision;
    if (!now.isUtc || (previous != null && now.isBefore(previous))) {
      return false;
    }
    _lastUtc = now;

    if (!const {'IP', 'AN'}.contains(platform) ||
        environment.isEmpty ||
        r.environment != environment ||
        r.origin != origin ||
        r.origin.toString() != origin.toString() ||
        origin.scheme != 'https' ||
        origin.host.isEmpty ||
        origin.authority != origin.host ||
        origin.hasQuery ||
        origin.hasFragment ||
        !const {'', '/'}.contains(origin.path) ||
        g.platform != platform ||
        g.build != '0.5.0+5' ||
        revision <= 0 ||
        revision > 9007199254740991 ||
        revision != _floor ||
        g.revision != revision ||
        !r.notBefore.isUtc ||
        !r.expires.isUtc ||
        now.isBefore(r.notBefore) ||
        !now.isBefore(r.expires) ||
        u.scheme != 'https' ||
        u.host.isEmpty ||
        u.port != 443 ||
        u.authority != u.host ||
        u.hasQuery ||
        u.hasFragment ||
        (prior != null &&
            revision == prior.committedRevision &&
            !_sameReceipt(r, prior))) {
      return false;
    }

    _accepted = r;
    return true;
  }

  CatalogReceipt? _read([CatalogReceipt? expected]) {
    if (_failed || _interrupted) return null;
    final committed = _source.verifyAndCommit();
    if (committed == null || !_observe(committed) || _interrupted) {
      return null;
    }

    final actual = _source.readBack();
    if (actual == null ||
        !_observe(actual) ||
        !_sameReceipt(committed, actual) ||
        actual.trustedNow.isBefore(committed.trustedNow) ||
        (expected != null &&
            (!_sameReceipt(expected, actual) ||
                actual.trustedNow.isBefore(expected.trustedNow))) ||
        _interrupted ||
        _failed) {
      return null;
    }
    return actual;
  }

  @override
  CatalogReceipt? verifyCommitAndReadBack() {
    if (!_begin()) return null;
    try {
      return _read();
    } catch (_) {
      return null;
    } finally {
      _busy = false;
    }
  }

  bool _live(_Lease lease) =>
      !_failed && identical(_active, lease) && !lease.closed;

  void _finish(_Lease lease) {
    if (!identical(_active, lease) || lease.released) return;

    lease.closed = true;
    lease.released = true;
    ++_generation;
    final notify = lease.ready;
    lease.ready = false;

    final occupied = _busy;
    if (occupied) _interrupted = true;
    _busy = true;

    try {
      try {
        _source.release(lease.ticket);
      } catch (_) {
        // Không tái sử dụng host nếu không chắc đã thu hồi xong.
        _failed = true;
      } finally {
        if (notify) {
          try {
            lease.ended();
          } catch (_) {
            _failed = true;
          }
        }
      }
    } finally {
      _active = null;
      _busy = occupied;
    }
  }

  void _closed(_Lease lease) {
    if (!identical(_active, lease) || lease.closed) return;
    lease.closed = true;
    if (!lease.ready) {
      // acquire vẫn sở hữu ngăn xếp; hoàn trả sau khi nó kết thúc.
      _interrupted = true;
      return;
    }
    _finish(lease);
  }

  void _control(_Lease lease, ControlEvent event, Object proof) {
    if (!_live(lease)) return;
    if (!lease.ready) {
      lease.closed = true;
      _interrupted = true;
      return;
    }
    if (_busy || lease.dispatching) {
      _finish(lease);
      return;
    }

    lease.dispatching = true;
    try {
      if (!_begin()) {
        _finish(lease);
        return;
      }
      bool authenticated;
      try {
        authenticated = _source.consumeControl(lease.ticket, event, proof);
        if (_interrupted || !_live(lease)) authenticated = false;
      } finally {
        _busy = false;
      }
      if (!authenticated) {
        _finish(lease);
        return;
      }
      if (_live(lease) && lease.ready) lease.emit(event);
    } catch (_) {
      _finish(lease);
    } finally {
      lease.dispatching = false;
    }
  }

  void _claim(Components parts) {
    final resources = <Object>[
      parts.device,
      parts.data,
      parts.vault,
      parts.restart,
      parts.audio,
      parts.book,
      parts.media,
      parts.viewer,
      parts.calls,
    ];
    var reused = false;
    for (final resource in resources) {
      if (_used[resource] == true) reused = true;
      _used[resource] = true;
    }
    if (reused) _deny();
  }

  @override
  Components bindFresh(
    CatalogReceipt fresh,
    void Function(ControlEvent) emit,
    void Function() ended,
  ) {
    if (!_begin()) _deny();
    _Lease? pending;
    try {
      if (_active != null || _opening) _deny();
      final receipt = _read(fresh);
      if (receipt == null ||
          receipt.grant.mandatory ||
          receipt.grant.maintenance == 'all') {
        _deny();
      }

      final lease = _Lease(emit, ended);
      pending = lease;
      _active = lease;
      ++_generation;

      final parts = _source.acquire(
        lease.ticket,
        receipt,
        (event, proof) => _control(lease, event, proof),
        () => _closed(lease),
      );

      _claim(parts);
      if (!_live(lease) || _interrupted) _deny();
      if (!parts.device.online ||
          !_live(lease) ||
          _interrupted ||
          _read(receipt) == null ||
          !_live(lease) ||
          _interrupted) {
        _deny();
      }

      lease.ready = true;
      return parts;
    } catch (_) {
      if (pending != null) _finish(pending);
      _deny();
    } finally {
      _busy = false;
    }
  }

  @override
  Future<bool> deliverExact(CatalogReceipt fresh) async {
    if (_opening || !_begin()) return false;
    _opening = true;
    final generation = _generation;
    try {
      late final CatalogReceipt receipt;
      late final Future<bool> result;
      try {
        final current = _read(fresh);
        if (current == null || !current.grant.update) return false;
        receipt = current;
        final url = receipt.grant.address.toString();
        if (url != fresh.grant.address.toString() ||
            _interrupted ||
            generation != _generation) {
          return false;
        }
        result = _source.handoffExact(receipt, url);
        if (_interrupted) {
          await result;
          return false;
        }
      } finally {
        _busy = false;
      }

      if (!await result ||
          _failed ||
          generation != _generation ||
          !_begin()) {
        return false;
      }
      try {
        return _read(receipt) != null &&
            generation == _generation &&
            !_interrupted;
      } finally {
        _busy = false;
      }
    } catch (_) {
      return false;
    } finally {
      _opening = false;
    }
  }
}

// Điểm gọi nội bộ cùng thư viện với launcher được bảo vệ.
void startProtectedInstallation(MobileProtectedSource? source) {
  ProtectedMobileHost? host;
  try {
    if (source != null) host = _Host(source);
  } catch (_) {
    host = null;
  }
  enterProtectedMobile(host);
}
