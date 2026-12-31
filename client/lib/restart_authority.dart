// N1 lib/restart_authority.dart
import 'calls/media.dart' show CallPort;
import 'contacts/controller.dart' show AddressBook;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'media/controller.dart' show MediaPort;
import 'media/viewer.dart' show MemoryViewer;
import 'messages/controller.dart' show AudioPort;
import 'restart/controller.dart' show Pending, RestartVault;
import 'restart_host.dart'
    show
        RestartBinding,
        RestartHostAuthority,
        RestartSnapshot,
        startRestartHost;
import 'restart_reconnect.dart'
    show R2ProtectedRestart, R2RestartReconnect;
import 'restart_store.dart'
    show R2VaultCapability, bindRestartStore, recoverRestartStore;
import 'runtime.dart' show Components, DeviceBinding, ProtectedPrivateData;

typedef RestartRecoveryPorts = ({
  Object ticket,
  RestartVault vault,
  R2VaultCapability source,
});

typedef RestartDevicePorts = ({
  Object ticket,
  Object grant,
  R2VaultCapability source,
  DeviceBinding device,
  RestartVault vault,
  ProtectedPrivateData data,
  AudioPort audio,
  AddressBook book,
  MediaPort media,
  MemoryViewer viewer,
  CallPort calls,
});

// Biên bảo vệ IP/AN. Không nhận cấu hình công khai làm chứng cứ.
// Các phép đồng bộ có giới hạn, không tái nhập ngoài thông báo đóng.
// Nguồn sở hữu sổ ticket độc lập; đăng ký trước mọi cấp phát,
// kể cả cấp dở. Không tái sử dụng ticket, grant hay capability.
// Thu hồi phải tuyến tính hóa với mọi giao dịch đang chờ.
abstract interface class RestartNativeSource {
  String get platform;
  String get environment;
  Uri get origin;

  // Catalog độc lập, pin, môi trường, bản, URL, sàn bền và UTC
  // không lùi; đọc lại độc lập, kiểm lại sau ngủ và tại biên OS.
  CatalogReceipt? verifyAndCommit();
  CatalogReceipt? readBack();
  Future<bool> handoffExact(CatalogReceipt receipt, String url);

  // Ảnh nguyên tử theo F0, gồm cả bản ghim độc lập và chốt bền.
  RestartSnapshot? inspect();

  // Chỉ quyền đối soát đúng ảnh. Cấm reserve và dispatch tại nguồn.
  RestartRecoveryPorts recover(Object ticket, RestartSnapshot expected);

  // Kiểm nguyên tử quyền, catalog, phiên và ảnh trước khi cấp.
  // Các cổng mới cùng ticket, máy, vault và cài đặt. Capability
  // thực hiện toàn bộ hợp đồng F1, kể cả kiểm quyền tại commit,
  // Q022, R2.1, R2.2 B và khóa đúng máy. Không cấp quyền nội dung.
  RestartDevicePorts issue(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  );

  // CAS đồng bộ một lần trên sổ độc lập tại điểm trao.
  // So toàn bộ receipt, quyền, hạn, sàn, giờ, thu hồi, ticket,
  // grant, phiên, revision, ảnh, pin, scope, nguồn capability,
  // máy, vault và identity từng cổng với đăng ký ban đầu.
  // Kiểm liên kết store/transport của lần ghép này; không chấp
  // nhận attempted, dispatched, terminal hoặc grant đã thử.
  // Không gọi callback hoặc cấp thêm tài nguyên trong CAS.
  bool commit(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    RestartDevicePorts issued,
    R2ProtectedRestart store,
    R2RestartReconnect transport,
    Components parts,
  );

  // Bằng chứng riêng, xác thực và tiêu nguyên tử một lần cho
  // đúng ticket đã redeem, máy, phiên và sự kiện còn hiệu lực.
  bool consumeControl(
    Object ticket,
    Object grant,
    DeviceBinding device,
    ControlEvent event,
    Object proof,
  );

  // Thu hồi đồng bộ, idempotent, kể cả cấp dở hoặc đã close.
  // Không đóng lại tài nguyên đã đóng. device.close và ngắt cuối
  // báo closed đồng bộ. Lỗi đóng capability cũng phải được ghi
  // nhận tại nguồn và chặn cấp tiếp, kể cả khi F1 đã bắt lỗi.
  void release(Object ticket);
}

enum _Phase {
  issuing,
  recovery,
  issued,
  assembling,
  assembled,
  redeeming,
  redeemed,
  consuming,
  closing,
  released,
}

sealed class _Lease {
  final Object ticket;
  final RestartSnapshot expected;
  _Phase phase = _Phase.issuing;
  R2ProtectedRestart? store;
  bool acquiring = true;
  bool cancelled = false;

  _Lease(this.ticket, this.expected);
}

final class _RecoveryLease extends _Lease {
  _RecoveryLease(super.ticket, super.expected);
}

final class _BindingLease extends _Lease {
  final CatalogReceipt receipt;
  final void Function(ControlEvent, Object) control;
  final void Function() closed;

  late final RestartDevicePorts ports;
  late final Components Function(R2RestartReconnect) assemble;
  R2RestartReconnect? transport;

  bool notified = false;
  bool dispatching = false;

  _BindingLease(
    super.ticket,
    super.expected,
    this.receipt,
    this.control,
    this.closed,
  );
}

final class _Authority implements RestartHostAuthority {
  final RestartNativeSource _native;
  final Duration _limit;
  final Expando<bool> _tickets = Expando<bool>();
  final Expando<bool> _sources = Expando<bool>();

  _Lease? _active;
  bool _failed = false;

  _Authority(this._native, this._limit);

  Never _deny() => throw StateError('Restart authority unavailable');

  @override
  String get platform => _native.platform;

  @override
  String get environment => _native.environment;

  @override
  Uri get origin => _native.origin;

  @override
  CatalogReceipt? verifyAndCommit() =>
      _failed ? null : _native.verifyAndCommit();

  @override
  CatalogReceipt? readBack() => _failed ? null : _native.readBack();

  @override
  Future<bool> handoffExact(CatalogReceipt receipt, String url) =>
      _failed
          ? Future<bool>.value(false)
          : _native.handoffExact(receipt, url);

  @override
  RestartSnapshot? inspect() => _failed ? null : _native.inspect();

  bool _at(_Lease lease, _Phase phase) =>
      !_failed &&
      identical(_active, lease) &&
      !lease.cancelled &&
      lease.phase == phase;

  void _begin(_Lease lease) {
    if (_failed ||
        _active != null ||
        _limit <= Duration.zero ||
        _tickets[lease.ticket] == true) {
      _deny();
    }
    _tickets[lease.ticket] = true;
    _active = lease;
  }

  void _claimSource(_Lease lease, Object ticket, R2VaultCapability source) {
    if (!_at(lease, _Phase.issuing) ||
        !identical(ticket, lease.ticket) ||
        _sources[source] == true) {
      _deny();
    }
    _sources[source] = true;
  }

  // Lúc cấp dở, giữ quyền hoàn trả cho ngăn xếp đang cấp.
  // Không giải phóng sớm rồi bỏ sót tài nguyên trả về muộn.
  void _finish(_Lease lease) {
    if (!identical(_active, lease) ||
        lease.phase == _Phase.closing ||
        lease.phase == _Phase.released) {
      return;
    }

    lease.cancelled = true;
    if (lease.acquiring) return;
    lease.phase = _Phase.closing;

    try {
      try {
        lease.store?.close();
      } catch (_) {
        _failed = true;
      } finally {
        try {
          _native.release(lease.ticket);
        } catch (_) {
          _failed = true;
        }
      }
    } finally {
      lease.phase = _Phase.released;
      if (identical(_active, lease)) _active = null;
    }

    if (_failed) _deny();
  }

  void _closed(_BindingLease lease) {
    if (!identical(_active, lease) || lease.notified) return;

    lease.notified = true;
    lease.cancelled = true;
    try {
      lease.closed();
    } catch (_) {
      _failed = true;
      rethrow;
    } finally {
      _finish(lease);
    }
  }

  @override
  void release(Object ticket) {
    final lease = _active;
    if (lease != null && identical(lease.ticket, ticket)) {
      _finish(lease);
    }
  }

  @override
  R2ProtectedRestart reconciliation(
    Object ticket,
    RestartSnapshot expected,
  ) {
    final lease = _RecoveryLease(ticket, expected);
    _begin(lease);
    try {
      final recovery = _native.recover(ticket, expected);
      _claimSource(lease, recovery.ticket, recovery.source);

      final store = recoverRestartStore(
        recovery.source,
        ticket,
        recovery.vault,
        expected,
        _limit,
      );
      lease.store = store;
      if (!_at(lease, _Phase.issuing)) _deny();

      lease.phase = _Phase.recovery;
      return store;
    } catch (_) {
      lease.cancelled = true;
      rethrow;
    } finally {
      lease.acquiring = false;
      if (lease.cancelled) _finish(lease);
    }
  }

  @override
  RestartBinding issue(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  ) {
    final lease = _BindingLease(ticket, expected, receipt, control, closed);
    _begin(lease);
    try {
      final ports = _native.issue(
        ticket,
        receipt,
        expected,
        (event, proof) => _control(lease, event, proof),
        () => _closed(lease),
      );
      _claimSource(lease, ports.ticket, ports.source);
      lease.ports = ports;

      final store = bindRestartStore(
        ports.source,
        ticket,
        ports.vault,
        expected,
        _limit,
      );
      lease.store = store;
      if (!_at(lease, _Phase.issuing)) _deny();

      lease.assemble = (transport) => _assemble(lease, transport);
      lease.phase = _Phase.issued;
      return (
        grant: ports.grant,
        device: ports.device,
        vault: ports.vault,
        restart: store,
        assemble: lease.assemble,
      );
    } catch (_) {
      lease.cancelled = true;
      rethrow;
    } finally {
      lease.acquiring = false;
      if (lease.cancelled) _finish(lease);
    }
  }

  Components _assemble(_BindingLease lease, R2RestartReconnect transport) {
    if (!_at(lease, _Phase.issued)) _deny();
    lease.phase = _Phase.assembling;

    try {
      final p = lease.ports;
      if (!identical(p.ticket, lease.ticket) ||
          !lease.store!.live ||
          !_at(lease, _Phase.assembling)) {
        _deny();
      }

      final Components parts = (
        device: p.device,
        data: p.data,
        vault: p.vault,
        restart: transport,
        audio: p.audio,
        book: p.book,
        media: p.media,
        viewer: p.viewer,
        calls: p.calls,
      );

      lease.transport = transport;
      lease.phase = _Phase.assembled;
      return parts;
    } catch (_) {
      _finish(lease);
      rethrow;
    }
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

  bool _sameSnapshot(RestartSnapshot a, RestartSnapshot b) =>
      identical(a.session, b.session) &&
      identical(a.revision, b.revision) &&
      a.installation == b.installation &&
      a.fence == b.fence &&
      a.attempted == b.attempted &&
      _samePending(a.pending, b.pending);

  bool _sameReceipt(CatalogReceipt a, CatalogReceipt b) =>
      a.grant == b.grant &&
      a.grant.address.toString() == b.grant.address.toString() &&
      a.origin == b.origin &&
      a.origin.toString() == b.origin.toString() &&
      a.environment == b.environment &&
      a.committedRevision == b.committedRevision &&
      a.notBefore == b.notBefore &&
      a.expires == b.expires &&
      a.trustedNow == b.trustedNow;

  bool _samePorts(_BindingLease lease, RestartBinding b, Components c) {
    final p = lease.ports;
    return identical(p.ticket, lease.ticket) &&
        identical(b.grant, p.grant) &&
        identical(b.device, p.device) &&
        identical(b.vault, p.vault) &&
        identical(b.restart, lease.store) &&
        identical(b.assemble, lease.assemble) &&
        identical(c.device, p.device) &&
        identical(c.data, p.data) &&
        identical(c.vault, p.vault) &&
        identical(c.restart, lease.transport) &&
        identical(c.audio, p.audio) &&
        identical(c.book, p.book) &&
        identical(c.media, p.media) &&
        identical(c.viewer, p.viewer) &&
        identical(c.calls, p.calls);
  }

  @override
  bool redeem(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    RestartBinding binding,
    Components parts,
  ) {
    final lease = _active;
    if (lease is! _BindingLease ||
        !identical(lease.ticket, ticket) ||
        !_at(lease, _Phase.assembled)) {
      return false;
    }

    lease.phase = _Phase.redeeming;
    var accepted = false;
    try {
      final p = lease.ports;
      final store = lease.store!;
      final transport = lease.transport!;

      if (!_sameReceipt(lease.receipt, receipt) ||
          !_sameSnapshot(lease.expected, expected) ||
          !_samePorts(lease, binding, parts) ||
          !p.source.live(ticket) ||
          !_at(lease, _Phase.redeeming) ||
          !store.live ||
          !_at(lease, _Phase.redeeming)) {
        return false;
      }

      if (!_native.commit(
            ticket,
            receipt,
            expected,
            p,
            store,
            transport,
            parts,
          ) ||
          !_at(lease, _Phase.redeeming)) {
        return false;
      }

      lease.phase = _Phase.redeemed;
      accepted = true;
      return true;
    } finally {
      if (!accepted) _finish(lease);
    }
  }

  void _control(_BindingLease lease, ControlEvent event, Object proof) {
    if (!identical(_active, lease) || lease.cancelled) return;
    if (!_at(lease, _Phase.redeemed) || lease.dispatching) {
      _finish(lease);
      return;
    }

    lease.dispatching = true;
    try {
      lease.control(event, proof);
    } catch (_) {
      _finish(lease);
      rethrow;
    } finally {
      lease.dispatching = false;
    }
  }

  @override
  bool consumeControl(Object ticket, ControlEvent event, Object proof) {
    final lease = _active;
    if (lease is! _BindingLease ||
        !identical(lease.ticket, ticket) ||
        !_at(lease, _Phase.redeemed) ||
        !lease.dispatching) {
      return false;
    }

    lease.phase = _Phase.consuming;
    var accepted = false;
    try {
      final p = lease.ports;
      if (identical(proof, ticket) ||
          identical(proof, p.grant) ||
          identical(proof, p.source) ||
          !_native.consumeControl(ticket, p.grant, p.device, event, proof) ||
          !_at(lease, _Phase.consuming)) {
        return false;
      }

      lease.phase = _Phase.redeemed;
      accepted = true;
      return true;
    } finally {
      if (!accepted) _finish(lease);
    }
  }
}

// Điểm gọi nội bộ cho launcher bảo vệ IP/AN, không export qua API ứng dụng.
// Không gắn main/capture; không dựng authority khi thiếu nguồn.
Future<void> startRestartAuthority(
  RestartNativeSource? native, {
  required Duration limit,
}) => startRestartHost(
  native == null ? null : _Authority(native, limit),
  limit: limit,
);
