// N1 lib/restart_host.dart
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'protected_host.dart'
    show MobileProtectedSource, startProtectedInstallation;
import 'restart/controller.dart' show Pending, RestartVault;
import 'restart_reconnect.dart'
    show R2Fence, R2ProtectedRestart, R2RestartReconnect;
import 'runtime.dart' show Components, DeviceBinding;

// Cổng nội bộ của launcher IP/AN. Không xuất qua giao thức ứng dụng.
// Các định danh Object dưới đây là capability, không phải dữ liệu tuần tự hóa.
typedef RestartSnapshot = ({
  Object session,
  Object revision,
  String installation,
  Pending? pending,
  R2Fence? fence,
  bool attempted,
});

typedef RestartBinding = ({
  Object grant,
  DeviceBinding device,
  RestartVault vault,
  R2ProtectedRestart restart,
  Components Function(R2RestartReconnect) assemble,
});

// Chỉ nguồn bảo vệ thực hiện hợp đồng này.
// Mọi thao tác đồng bộ phải có giới hạn thời gian và không tái nhập.
abstract interface class RestartHostAuthority {
  String get platform;
  String get environment;
  Uri get origin;

  CatalogReceipt? verifyAndCommit();
  CatalogReceipt? readBack();
  Future<bool> handoffExact(CatalogReceipt receipt, String url);

  // Đọc nguyên tử quyền, phiên, cài đặt, head, bản ghim độc lập,
  // chốt bền và attempted. Không rõ trạng thái thì trả null hoặc ném.
  // session và revision ổn định theo identity cho cùng phiên và ảnh.
  // revision thay đổi khi bất kỳ trạng thái liên quan nào thay đổi.
  // Không được hạ dispatched/terminal thành fresh hay xóa attempted.
  RestartSnapshot? inspect();

  // Đăng ký ticket trước khi cấp bất kỳ tài nguyên nào.
  // Chỉ cấp quyền đối soát đúng ảnh; reserve và dispatch bị cấm
  // ngay tại nguồn. close chỉ thu hồi capability đối soát này.
  R2ProtectedRestart reconciliation(
    Object ticket,
    RestartSnapshot expected,
  );

  // Kiểm nguyên tử quyền, catalog, phiên, ảnh và trạng thái lệnh.
  // Đăng ký ticket trước khi cấp, kể cả khi sau đó ném ngoại lệ.
  // Cấp grant một lần và các tài nguyên mới thuộc chính ticket này.
  // restart cùng device, vault, cài đặt và bản ghim cấp của vault.
  // assemble chỉ ghép các cổng của ticket, không cấp quyền nội dung.
  // Mọi thao tác R2 kiểm quyền và chốt tại điểm sử dụng theo F1;
  // giữ Q022, R2.1 và yêu cầu chứng cứ PIN cũ R2.2 B.
  RestartBinding issue(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  );

  // CAS đồng bộ tại điểm trao cổng: kiểm lại toàn bộ ảnh, quyền,
  // catalog, ticket, grant, các identity tài nguyên và bản ghim đó.
  // Chỉ tiêu thụ grant đúng một lần; không cấp lại sau thất bại.
  // Không chấp nhận terminal, attempted hoặc dispatched.
  bool redeem(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    RestartBinding binding,
    Components parts,
  );

  // Tiêu thụ bằng chứng riêng cho đúng ticket, máy và sự kiện.
  bool consumeControl(Object ticket, ControlEvent event, Object proof);

  // Thu hồi đồng bộ toàn bộ tài nguyên đã cấp hoặc đang cấp.
  // Idempotent theo ticket; không đóng lại thiết bị đã đóng.
  // device.close và ngắt cuối phải gọi closed đồng bộ.
  void release(Object ticket);
}

Never _deny() => throw StateError('protected restart unavailable');

bool _samePending(Pending a, Pending b) =>
    a.install == b.install &&
    a.origin == b.origin &&
    a.oldAccount == b.oldAccount &&
    a.device == b.device &&
    a.operation == b.operation &&
    a.generation == b.generation &&
    a.pinEpoch == b.pinEpoch;

bool _valid(RestartSnapshot s) {
  if (s.installation.isEmpty) return false;
  final p = s.pending;
  if (p == null) return s.fence == null && !s.attempted;
  return p.matches(s.installation) && s.fence != null;
}

bool _sameSession(RestartSnapshot a, RestartSnapshot b) =>
    identical(a.session, b.session) && a.installation == b.installation;

bool _sameSnapshot(RestartSnapshot a, RestartSnapshot b) {
  if (!_valid(a) ||
      !_valid(b) ||
      !_sameSession(a, b) ||
      !identical(a.revision, b.revision) ||
      a.fence != b.fence ||
      a.attempted != b.attempted) {
    return false;
  }
  final p = a.pending;
  final q = b.pending;
  return p == null ? q == null : q != null && _samePending(p, q);
}

bool _admissible(RestartSnapshot s) =>
    _valid(s) &&
    !s.attempted &&
    (s.pending == null || s.fence == R2Fence.fresh);

final class _Lease {
  final Object ticket;
  bool closed = false;
  bool ready = false;
  bool released = false;

  _Lease(this.ticket);
}

final class _RestartSource implements MobileProtectedSource {
  final RestartHostAuthority _authority;
  final Duration _limit;
  final RestartSnapshot _initial;
  final Expando<bool> _used;
  _Lease? _active;
  bool _failed = false;
  bool _busy = false;

  @override
  final String platform;
  @override
  final String environment;
  @override
  final Uri origin;

  _RestartSource(
    RestartHostAuthority authority,
    this._limit,
    this._initial,
    this._used,
  )   : _authority = authority,
        platform = authority.platform,
        environment = authority.environment,
        origin = authority.origin;

  bool _live(_Lease lease) =>
      !_failed &&
      identical(_active, lease) &&
      !lease.closed &&
      !lease.released;

  RestartSnapshot _inspect() {
    if (_failed) _deny();
    final s = _authority.inspect();
    if (s == null || !_sameSession(_initial, s) || !_admissible(s)) {
      _deny();
    }
    return s;
  }

  void _claim(Object value) {
    if (_used[value] == true) _deny();
    _used[value] = true;
  }

  @override
  CatalogReceipt? verifyAndCommit() =>
      _failed ? null : _authority.verifyAndCommit();

  @override
  CatalogReceipt? readBack() =>
      _failed ? null : _authority.readBack();

  @override
  Future<bool> handoffExact(CatalogReceipt receipt, String url) =>
      _failed
          ? Future<bool>.value(false)
          : _authority.handoffExact(receipt, url);

  @override
  Components acquire(
    Object ticket,
    CatalogReceipt receipt,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  ) {
    if (_failed || _busy || _active != null) _deny();
    _busy = true;
    final lease = _Lease(ticket);
    _active = lease;
    try {
      _claim(ticket);
      final expected = _inspect();
      if (!_live(lease)) _deny();

      void end() {
        if (!identical(_active, lease) || lease.closed) return;
        lease.closed = true;
        lease.ready = false;
        closed();
      }

      void event(ControlEvent e, Object proof) {
        if (!_live(lease)) return;
        if (!lease.ready) {
          end();
          return;
        }
        control(e, proof);
      }

      final binding = _authority.issue(
        ticket,
        receipt,
        expected,
        event,
        end,
      );
      if (!_live(lease)) _deny();

      _claim(binding.grant);
      _claim(binding.device);
      _claim(binding.vault);
      _claim(binding.restart);

      if (!binding.restart.live ||
          binding.restart.installation != expected.installation ||
          binding.vault.installation != expected.installation ||
          !binding.device.online ||
          binding.device.restartPending != (expected.pending != null) ||
          binding.vault.blocked != (expected.pending != null) ||
          !_live(lease)) {
        _deny();
      }

      final transport = R2RestartReconnect(binding.restart, _limit);
      final parts = binding.assemble(transport);
      if (!_live(lease) ||
          !identical(parts.restart, transport) ||
          !identical(parts.device, binding.device) ||
          !identical(parts.vault, binding.vault)) {
        _deny();
      }

      _claim(parts.data);
      _claim(parts.audio);
      _claim(parts.book);
      _claim(parts.media);
      _claim(parts.viewer);
      _claim(parts.calls);

      final current = _inspect();
      if (!_sameSnapshot(expected, current) ||
          !binding.restart.live ||
          binding.restart.installation != expected.installation ||
          binding.vault.installation != expected.installation ||
          !binding.device.online ||
          binding.vault.blocked != (expected.pending != null) ||
          binding.device.restartPending != (expected.pending != null) ||
          !_live(lease)) {
        _deny();
      }

      if (!_authority.redeem(ticket, receipt, expected, binding, parts) ||
          !_live(lease)) {
        _deny();
      }

      lease.ready = true;
      return parts;
    } catch (_) {
      release(ticket);
      _deny();
    } finally {
      _busy = false;
    }
  }

  @override
  bool consumeControl(Object ticket, ControlEvent event, Object proof) {
    final lease = _active;
    if (lease == null ||
        !identical(lease.ticket, ticket) ||
        !lease.ready ||
        !_live(lease) ||
        _busy) {
      return false;
    }
    _busy = true;
    try {
      return _authority.consumeControl(ticket, event, proof) &&
          _live(lease) &&
          lease.ready;
    } catch (_) {
      return false;
    } finally {
      _busy = false;
    }
  }

  @override
  void release(Object ticket) {
    final lease = _active;
    if (lease == null ||
        !identical(lease.ticket, ticket) ||
        lease.released) {
      return;
    }

    lease.closed = true;
    lease.ready = false;
    lease.released = true;
    try {
      _authority.release(ticket);
    } catch (_) {
      _failed = true;
      rethrow;
    } finally {
      if (identical(_active, lease)) _active = null;
    }
  }
}

Future<_RestartSource?> _prepare(
  RestartHostAuthority authority,
  Duration limit,
) async {
  if (limit <= Duration.zero) return null;

  final used = Expando<bool>('restart host ownership');
  final initial = authority.inspect();
  if (initial == null ||
      !_valid(initial) ||
      initial.fence == R2Fence.terminal) {
    return null;
  }

  if (!_admissible(initial)) {
    final pending = initial.pending;
    if (pending == null) return null;

    final ticket = Object();
    used[ticket] = true;
    try {
      final recovery = authority.reconciliation(ticket, initial);
      used[recovery] = true;

      final pin = recovery.recoveryPin;
      final current = authority.inspect();
      if (!recovery.live ||
          recovery.installation != initial.installation ||
          pin == null ||
          !_samePending(pending, pin) ||
          current == null ||
          !_sameSnapshot(initial, current)) {
        return null;
      }

      final reconnect = R2RestartReconnect(recovery, limit);
      if (!await reconnect.recoverBeforeBind()) return null;
    } finally {
      authority.release(ticket);
    }

    final settled = authority.inspect();
    if (settled == null ||
        !_sameSession(initial, settled) ||
        !_admissible(settled) ||
        settled.pending != null ||
        identical(initial.revision, settled.revision)) {
      return null;
    }
    return _RestartSource(authority, limit, settled, used);
  }

  final checked = authority.inspect();
  if (checked == null || !_sameSnapshot(initial, checked)) return null;
  return _RestartSource(authority, limit, checked, used);
}

// Điểm gọi nội bộ trước bootstrap, không thay main/capture.
// Rebind đồng bộ gặp lệnh cần đối soát phải từ chối cấp;
// chỉ launcher bảo vệ mới được thực hiện vòng chuẩn bị mới.
Future<void> startRestartHost(
  RestartHostAuthority? authority, {
  required Duration limit,
}) async {
  MobileProtectedSource? source;
  try {
    if (authority != null) source = await _prepare(authority, limit);
  } catch (_) {
    source = null;
  }
  startProtectedInstallation(source);
}
