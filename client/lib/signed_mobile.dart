import 'active_bundle.dart' show ActiveBundle, BundleInputs;
import 'contacts/controller.dart' show AddressBook;
import 'identity/entry_device.dart' show EntryDevice;
import 'identity/phone_install.dart' show PhoneInstallation;
import 'identity/sealed_entry_vault.dart' show SealedEntryVault, VaultTransactions;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'media/scoped_viewer.dart' show ViewerDevice;
import 'media/sealed_upload.dart' show UploadDevice;
import 'messages/controller.dart' show AudioPort;
import 'native_chat.dart' show NativeChatDevices, NativeEntrySource;
import 'restart/controller.dart' show RestartVault;
import 'restart_authority.dart' show RestartDevicePorts, RestartRecoveryPorts;
import 'restart_host.dart' show RestartSnapshot;
import 'restart_reconnect.dart' show R2ProtectedRestart, R2RestartReconnect;
import 'restart_store.dart' show R2VaultScope;
import 'runtime.dart' show Components, DeviceBinding;

/// Registers services synchronously without delivering events before return.
typedef MobileStart = void Function() Function(Object ticket, ActiveBundle bundle);

typedef MobileRecovery = ({
  EntryDevice device,
  RestartVault vault,
  VaultTransactions transactions,
});

typedef MobileBinding = ({
  Object grant,
  BundleInputs inputs,
  RestartVault vault,
  VaultTransactions transactions,
  AudioPort audio,
  AddressBook book,
  UploadDevice media,
  ViewerDevice viewer,
});

/// Paired, compiled IP/AN issuer only. Pins and all evidence come from the
/// protected deployment, never from application configuration or UI claims.
/// Verify signatures, exact origin and URL, environment, authorization,
/// trusted nondecreasing UTC and durable catalog floors independently on
/// every use, including readback, wake and OS handoff without redirects.
/// Inspect the current snapshot and independent vault pin atomically.
/// Begin records ownership before allocation, including partial failures.
/// Recheck the entire snapshot, session, revision, pin, scope, permissions,
/// clocks and catalog under lock at acquisition, registration and commit.
/// Recovery cannot reserve or dispatch. All resources are fresh, scoped to
/// one ticket and revoked synchronously with outstanding transactions.
/// Register binds every raw and wrapped identity to the original allocation.
/// Commit is a bounded synchronous durable one-shot CAS, without callbacks
/// or allocation. Authenticate the exact registered grant, ports, device,
/// vault, installation, store, transport and components and reject attempted,
/// dispatched or terminal state. Never retry a grant after any attempt.
/// Consume independent signed event evidence atomically once for the live
/// redeemed ticket, grant, device, session and event. Only deliver protected
/// callbacks. Release is synchronous and idempotent even after failed begin,
/// closes only this ticket's resources once and permanently fences close
/// failures. Native operations must not reenter except for terminal close.
abstract interface class MobileIssuer {
  String get platform;
  String get environment;
  Uri get origin;
  CatalogReceipt? verifyAndCommit();
  CatalogReceipt? readBack();
  Future<bool> handoffExact(CatalogReceipt receipt, String url);
  RestartSnapshot? inspect();
  bool begin(
    Object ticket,
    R2VaultScope scope,
    RestartSnapshot expected,
    CatalogReceipt? receipt,
  );
  MobileRecovery recover(Object ticket, RestartSnapshot expected);
  MobileBinding acquire(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  );
  /// Synchronous, non-reentrant recheck of native ownership and liveness
  /// from acquisition through release, including after commit.
  bool current(Object ticket);
  bool register(NativeChatDevices raw, RestartDevicePorts ports);
  bool commit(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    RestartDevicePorts issued,
    R2ProtectedRestart store,
    R2RestartReconnect transport,
    Components parts,
  );
  bool consumeControl(
    Object ticket,
    Object grant,
    DeviceBinding device,
    ControlEvent event,
    Object proof,
  );
  void release(Object ticket);
}

enum _Phase { acquiring, recovery, raw, registering, registered, committing, redeemed, consuming, retired }

final class _Ticket {
  final Object ticket;
  final RestartSnapshot expected;
  final CatalogReceipt? receipt;
  _Phase phase = _Phase.acquiring;
  bool busy = false;
  bool notified = false;
  bool dispatching = false;
  ControlEvent? event;
  Object? proof;
  ActiveBundle? bundle;
  void Function()? detach;
  NativeChatDevices? raw;
  RestartDevicePorts? ports;

  _Ticket(this.ticket, this.expected, this.receipt);
}

final _used = Expando<bool>();

final class SignedMobile extends NativeEntrySource {
  final MobileIssuer _issuer;
  final PhoneInstallation _installation;
  final MobileStart _startServices;
  @override
  final String platform;
  @override
  final String environment;
  @override
  final Uri origin;
  final Map<Object, _Ticket> _tickets = Map<Object, _Ticket>.identity();
  bool _failed = false;

  SignedMobile(MobileIssuer issuer, PhoneInstallation installation, MobileStart start)
      : _issuer = issuer,
        _installation = installation,
        _startServices = start,
        platform = issuer.platform,
        environment = issuer.environment,
        origin = issuer.origin {
    final firebase = installation.firebase;
    if ((platform != 'IP' && platform != 'AN') ||
        firebase.platform != platform ||
        firebase.environment != environment ||
        environment.isEmpty ||
        environment.trim() != environment ||
        origin.scheme != 'https' ||
        origin.host.isEmpty ||
        origin.userInfo.isNotEmpty ||
        origin.hasQuery ||
        origin.hasFragment ||
        (origin.path.isNotEmpty && origin.path != '/') ||
        !_pinned()) {
      _deny();
    }
  }

  Never _deny() => throw StateError('Signed mobile unavailable');

  bool _pinned() =>
      !_failed &&
      _issuer.platform == platform &&
      _issuer.environment == environment &&
      _issuer.origin.toString() == origin.toString();

  bool _matches(CatalogReceipt receipt) =>
      receipt.environment == environment &&
      receipt.origin.toString() == origin.toString();

  CatalogReceipt? _catalog(CatalogReceipt? Function() read) {
    if (!_pinned()) return null;
    final receipt = read();
    return receipt != null && _matches(receipt) && _pinned() ? receipt : null;
  }

  @override
  CatalogReceipt? verifyAndCommit() => _catalog(_issuer.verifyAndCommit);

  @override
  CatalogReceipt? readBack() => _catalog(_issuer.readBack);

  @override
  Future<bool> handoffExact(CatalogReceipt receipt, String url) async {
    if (!_pinned() || !_matches(receipt) ||
        receipt.grant.address.toString() != url) {
      return false;
    }
    return await _issuer.handoffExact(receipt, url) && _pinned();
  }

  @override
  RestartSnapshot? inspect() {
    if (!_pinned()) return null;
    final snapshot = _issuer.inspect();
    return _pinned() ? snapshot : null;
  }

  void _claim(Object value) {
    if (_used[value] == true) _deny();
    _used[value] = true;
  }

  bool _at(_Ticket lease, _Phase phase) =>
      !_failed && identical(_tickets[lease.ticket], lease) && lease.phase == phase;

  bool _owned(_Ticket lease) =>
      !_failed && identical(_tickets[lease.ticket], lease) &&
      lease.phase != _Phase.retired;

  bool _current(_Ticket lease) =>
      _owned(lease) && _pinned() && _owned(lease) &&
      _issuer.current(lease.ticket) &&
      _owned(lease) && _pinned() && _owned(lease);

  void _check(_Ticket lease, _Phase phase) {
    if (!_at(lease, phase) || !_pinned() || !_at(lease, phase)) _deny();
  }

  void _retire(_Ticket lease) {
    lease.phase = _Phase.retired;
    lease.proof = null;
    lease.event = null;
    if (lease.busy || !identical(_tickets[lease.ticket], lease)) return;
    _tickets.remove(lease.ticket);
    try {
      try {
        lease.detach?.call();
      } finally {
        try {
          lease.bundle?.close();
        } finally {
          _issuer.release(lease.ticket);
        }
      }
    } catch (_) {
      _failed = true;
      _deny();
    }
  }

  T _run<T>(_Ticket lease, T Function() action) {
    if (lease.busy) _deny();
    lease.busy = true;
    try {
      return action();
    } catch (_) {
      _retire(lease);
      _deny();
    } finally {
      lease.busy = false;
      if (lease.phase == _Phase.retired) _retire(lease);
    }
  }

  _Ticket _start(Object ticket, RestartSnapshot expected, CatalogReceipt? receipt) {
    if (_failed || _tickets.containsKey(ticket)) _deny();
    _claim(ticket);
    final lease = _Ticket(ticket, expected, receipt);
    _tickets[ticket] = lease;
    return lease;
  }

  void _begin(_Ticket lease, R2VaultScope scope) {
    _check(lease, _Phase.acquiring);
    final receipt = lease.receipt;
    if ((receipt != null && !_matches(receipt)) ||
        !_issuer.begin(lease.ticket, scope, lease.expected, receipt)) {
      _deny();
    }
    _check(lease, _Phase.acquiring);
  }

  SealedEntryVault _seal(
    _Ticket lease,
    EntryDevice device,
    VaultTransactions transactions,
    RestartVault vault,
    R2VaultScope scope,
  ) {
    _claim(device);
    _claim(transactions);
    _claim(vault);
    _check(lease, _Phase.acquiring);
    final source = SealedEntryVault(
      device, transactions, lease.ticket, scope, vault, lease.expected,
    );
    _claim(source);
    final image = source.read(lease.ticket);
    if (!identical(image.ticket, lease.ticket) ||
        !identical(image.vault, vault) ||
        image.scope != scope ||
        image.locked ||
        !source.live(lease.ticket)) {
      _deny();
    }
    _check(lease, _Phase.acquiring);
    return source;
  }

  @override
  RestartRecoveryPorts recover(Object ticket, RestartSnapshot expected) {
    final lease = _start(ticket, expected, null);
    return _run<RestartRecoveryPorts>(lease, () {
      _begin(lease, R2VaultScope.recovery);
      final allocation = _issuer.recover(ticket, expected);
      final source = _seal(
        lease, allocation.device, allocation.transactions, allocation.vault,
        R2VaultScope.recovery,
      );
      lease.phase = _Phase.recovery;
      return (ticket: ticket, vault: allocation.vault, source: source);
    });
  }

  void _closed(_Ticket lease, void Function() closed) {
    if (!identical(_tickets[lease.ticket], lease) || lease.notified) return;
    lease.notified = true;
    lease.phase = _Phase.retired;
    try {
      closed();
    } finally {
      _retire(lease);
    }
  }

  void _control(
    _Ticket lease,
    void Function(ControlEvent, Object) control,
    ControlEvent event,
    Object proof,
  ) {
    if (!identical(_tickets[lease.ticket], lease) ||
        lease.phase == _Phase.retired) return;
    if (!_at(lease, _Phase.redeemed) || lease.busy || lease.dispatching) {
      _retire(lease);
      return;
    }
    lease.dispatching = true;
    lease.event = event;
    lease.proof = proof;
    try {
      control(event, proof);
      if (lease.proof != null) _retire(lease);
    } catch (_) {
      _retire(lease);
      rethrow;
    } finally {
      lease.dispatching = false;
      lease.event = null;
      lease.proof = null;
    }
  }

  @override
  NativeChatDevices acquireRaw(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  ) {
    final lease = _start(ticket, expected, receipt);
    return _run<NativeChatDevices>(lease, () {
      _begin(lease, R2VaultScope.binding);
      final allocation = _issuer.acquire(
        ticket, receipt, expected,
        (event, proof) => _control(lease, control, event, proof),
        () => _closed(lease, closed),
      );
      final bundle = ActiveBundle(
        allocation.inputs, platform, environment, _installation,
        () => _current(lease),
      );
      lease.bundle = bundle;
      _check(lease, _Phase.acquiring);
      for (final value in <Object>[
        allocation.grant, bundle.device, bundle.data, allocation.audio,
        allocation.book, allocation.media, allocation.viewer, bundle.calls,
      ]) {
        _claim(value);
      }
      final source = _seal(
        lease, bundle.device.entryDevice, allocation.transactions,
        allocation.vault, R2VaultScope.binding,
      );
      final NativeChatDevices raw = (
        ticket: ticket, grant: allocation.grant, source: source,
        device: bundle.device, data: bundle.data, vault: allocation.vault,
        audio: allocation.audio, book: allocation.book, media: allocation.media,
        viewer: allocation.viewer, calls: bundle.calls,
      );
      lease.raw = raw;
      lease.phase = _Phase.raw;
      return raw;
    });
  }

  bool _sameRaw(NativeChatDevices a, NativeChatDevices b) =>
      identical(a.ticket, b.ticket) && identical(a.grant, b.grant) &&
      identical(a.source, b.source) && identical(a.device, b.device) &&
      identical(a.data, b.data) && identical(a.vault, b.vault) &&
      identical(a.audio, b.audio) && identical(a.book, b.book) &&
      identical(a.media, b.media) && identical(a.viewer, b.viewer) &&
      identical(a.calls, b.calls);

  bool _bound(NativeChatDevices raw, RestartDevicePorts ports) =>
      identical(raw.ticket, ports.ticket) && identical(raw.grant, ports.grant) &&
      identical(raw.source, ports.source) && identical(raw.device, ports.device) &&
      identical(raw.data, ports.data) && identical(raw.vault, ports.vault) &&
      identical(raw.audio, ports.audio) && identical(raw.book, ports.book) &&
      identical(raw.data.editDevice, raw.device) &&
      identical(raw.source.transport.device, raw.device.entryDevice) &&
      raw.source.live(raw.ticket);

  @override
  bool register(NativeChatDevices raw, RestartDevicePorts ports) {
    final lease = _tickets[raw.ticket];
    if (lease == null || lease.busy || !_at(lease, _Phase.raw)) return false;
    return _run<bool>(lease, () {
      lease.phase = _Phase.registering;
      if (!_sameRaw(lease.raw!, raw) || !_bound(raw, ports)) _deny();
      _claim(ports.media);
      _claim(ports.viewer);
      _claim(ports.calls);
      _check(lease, _Phase.registering);
      if (!_issuer.register(raw, ports) || !_bound(raw, ports)) _deny();
      _check(lease, _Phase.registering);
      lease.ports = ports;
      lease.phase = _Phase.registered;
      return true;
    });
  }

  @override
  bool commit(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    RestartDevicePorts issued,
    R2ProtectedRestart store,
    R2RestartReconnect transport,
    Components parts,
  ) {
    final lease = _tickets[ticket];
    if (lease == null || lease.busy || !_at(lease, _Phase.registered)) {
      return false;
    }
    return _run<bool>(lease, () {
      lease.phase = _Phase.committing;
      final p = lease.ports!;
      if (!_matches(receipt) ||
          !identical(expected.session, lease.expected.session) ||
          !identical(expected.revision, lease.expected.revision) ||
          expected.attempted ||
          !_bound(lease.raw!, issued) ||
          !identical(issued.media, p.media) ||
          !identical(issued.viewer, p.viewer) ||
          !identical(issued.calls, p.calls) ||
          !identical(parts.device, p.device) ||
          !identical(parts.data, p.data) ||
          !identical(parts.vault, p.vault) ||
          !identical(parts.restart, transport) ||
          !identical(parts.audio, p.audio) ||
          !identical(parts.book, p.book) ||
          !identical(parts.media, p.media) ||
          !identical(parts.viewer, p.viewer) ||
          !identical(parts.calls, p.calls) ||
          !store.live || store.installation != expected.installation) {
        _retire(lease);
        return false;
      }
      _claim(store);
      _claim(transport);
      _check(lease, _Phase.committing);
      if (!_issuer.commit(ticket, receipt, expected, issued, store, transport, parts) ||
          !_at(lease, _Phase.committing)) {
        _retire(lease);
        return false;
      }
      if (!_current(lease) || !_at(lease, _Phase.committing)) {
        _retire(lease);
        return false;
      }
      lease.detach = _startServices(ticket, lease.bundle!);
      if (!_current(lease) || !_at(lease, _Phase.committing)) {
        _retire(lease);
        return false;
      }
      lease.phase = _Phase.redeemed;
      return true;
    });
  }

  @override
  bool consumeControl(
    Object ticket,
    Object grant,
    DeviceBinding device,
    ControlEvent event,
    Object proof,
  ) {
    final lease = _tickets[ticket];
    if (lease == null || lease.busy || !_at(lease, _Phase.redeemed) ||
        !lease.dispatching || !identical(lease.event, event) ||
        !identical(lease.proof, proof)) {
      return false;
    }
    return _run<bool>(lease, () {
      lease.phase = _Phase.consuming;
      lease.proof = null;
      lease.event = null;
      final p = lease.ports!;
      if (!identical(grant, p.grant) || !identical(device, p.device) ||
          identical(proof, ticket) || identical(proof, grant) ||
          identical(proof, p.source) || !p.source.live(ticket)) {
        _retire(lease);
        return false;
      }
      _claim(proof);
      _check(lease, _Phase.consuming);
      if (!_issuer.consumeControl(ticket, grant, device, event, proof) ||
          !_at(lease, _Phase.consuming)) {
        _retire(lease);
        return false;
      }
      _check(lease, _Phase.consuming);
      lease.phase = _Phase.redeemed;
      return true;
    });
  }

  @override
  void release(Object ticket) {
    final lease = _tickets[ticket];
    if (lease != null) _retire(lease);
  }
}
