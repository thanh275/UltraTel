import 'catalog_guard.dart' show CatalogGuard;
import 'contacts/native_book.dart' show NativeAddressBook;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'native_chat.dart' show NativeChatDevices;
import 'restart_authority.dart' show RestartDevicePorts;
import 'restart_host.dart' show RestartSnapshot;
import 'restart_reconnect.dart' show R2ProtectedRestart, R2RestartReconnect;
import 'restart_store.dart' show R2VaultScope;
import 'runtime.dart' show Components, DeviceBinding;
import 'signed_mobile.dart' show MobileBinding, MobileIssuer, MobileRecovery;

typedef MobileOperations = ({
  RestartSnapshot? Function() inspect,
  bool Function(Object, R2VaultScope, RestartSnapshot, CatalogReceipt?) begin,
  MobileRecovery Function(Object, RestartSnapshot) recover,
  MobileBinding Function(
    Object, CatalogReceipt, RestartSnapshot,
    void Function(ControlEvent, Object), void Function(),
    NativeAddressBook,
  ) acquire,
  bool Function(Object) current,
  bool Function(NativeChatDevices, RestartDevicePorts) register,
  bool Function(
    Object, CatalogReceipt, RestartSnapshot, RestartDevicePorts,
    R2ProtectedRestart, R2RestartReconnect, Components,
  ) commit,
  bool Function(Object, Object, DeviceBinding, ControlEvent, Object) consumeControl,
  void Function(Object) release,
});

final _admitted = Expando<bool>();

final class _Lease {
  final Object ticket;
  final RestartSnapshot expected;
  final CatalogReceipt? receipt;
  Object? grant;
  NativeAddressBook? book;
  bool terminated = false;
  RestartDevicePorts? ports;
  bool begun = false;
  bool committed = false;

  _Lease(this.ticket, this.expected, this.receipt);

  bool matches(RestartSnapshot snapshot) =>
      identical(snapshot.session, expected.session) &&
      identical(snapshot.revision, expected.revision) &&
      snapshot.installation == expected.installation &&
      snapshot.pending == expected.pending &&
      snapshot.fence == expected.fence &&
      snapshot.attempted == expected.attempted;
}

final class LeasedMobile implements MobileIssuer {
  final CatalogGuard _catalog;
  final MobileOperations _operations;
  final Map<Object, _Lease> _leases = Map<Object, _Lease>.identity();
  final List<Object> _pending = [];
  bool _closed = false;
  bool _busy = false;

  LeasedMobile({required CatalogGuard catalog, required MobileOperations operations})
      : _catalog = catalog,
        _operations = operations {
    if (platform != 'IP' && platform != 'AN') _deny();
  }

  Never _deny() => throw StateError('Mobile lease unavailable');

  @override
  String get platform => _catalog.platform;
  @override
  String get environment => _catalog.environment;
  @override
  Uri get origin => _catalog.origin;
  @override
  CatalogReceipt? verifyAndCommit() => _catalog.verifyAndCommit();
  @override
  CatalogReceipt? readBack() => _catalog.readBack();
  @override
  Future<bool> handoffExact(CatalogReceipt receipt, String url) =>
      _catalog.handoffExact(receipt, url);

  bool _owns(_Lease lease) =>
      !_closed && identical(_leases[lease.ticket], lease);

  bool _authenticated(_Lease lease) {
    final receipt = lease.receipt;
    return _owns(lease) &&
        (receipt == null ? _catalog.current() : _catalog.matches(receipt)) &&
        _owns(lease);
  }

  bool _live(_Lease lease) =>
      lease.begun && _authenticated(lease) &&
      _operations.current(lease.ticket) && _authenticated(lease);

  void _drain() {
    if (_busy) return;
    _busy = true;
    var failed = false;
    try {
      while (_pending.isNotEmpty) {
        final ticket = _pending.removeLast();
        try {
          _operations.release(ticket);
        } catch (_) {
          failed = true;
          close();
        }
      }
    } finally {
      _busy = false;
    }
    if (failed) _deny();
  }

  T? _run<T extends Object>(
    _Lease lease,
    T Function() action, {
    bool starting = false,
  }) {
    if (_busy || !_owns(lease)) return null;
    _busy = true;
    try {
      if (!(starting ? _authenticated(lease) : _live(lease))) _deny();
      final result = action();
      if (result is bool && !result) _deny();
      if (starting) lease.begun = true;
      if (!_live(lease)) _deny();
      return result;
    } catch (_) {
      release(lease.ticket);
      return null;
    } finally {
      _busy = false;
      _drain();
    }
  }

  @override
  RestartSnapshot? inspect() {
    if (_closed || _busy) return null;
    _busy = true;
    try {
      if (!_catalog.current() || _closed) return null;
      final snapshot = _operations.inspect();
      return !_closed && _catalog.current() && !_closed ? snapshot : null;
    } catch (_) {
      return null;
    } finally {
      _busy = false;
      _drain();
    }
  }

  @override
  bool begin(
    Object ticket,
    R2VaultScope scope,
    RestartSnapshot expected,
    CatalogReceipt? receipt,
  ) {
    if (_closed || _busy ||
        (scope == R2VaultScope.recovery) != (receipt == null)) return false;
    try {
      if (_admitted[ticket] == true) return false;
      _admitted[ticket] = true;
    } catch (_) {
      return false;
    }
    final lease = _Lease(ticket, expected, receipt);
    _leases[ticket] = lease;
    return _run<bool>(lease, () =>
        _operations.begin(ticket, scope, expected, receipt), starting: true) ?? false;
  }

  @override
  MobileRecovery recover(Object ticket, RestartSnapshot expected) {
    final lease = _leases[ticket];
    if (lease == null || lease.receipt != null) _deny();
    return _run<MobileRecovery>(lease, () {
      if (!lease.matches(expected) || !_owns(lease)) _deny();
      return _operations.recover(ticket, expected);
    }) ?? _deny();
  }

  bool _bookCurrent(_Lease lease) {
    if (_busy || !_owns(lease) || !lease.committed) return false;
    try {
      return current(lease.ticket) && !_busy && _owns(lease) && lease.committed;
    } catch (_) {
      return false;
    }
  }

  void _terminate(_Lease lease, [void Function()? closed]) {
    if (lease.terminated) return;
    lease.terminated = true;
    final book = lease.book;
    lease.book = null;
    _pending.add(lease.ticket);
    final wasBusy = _busy;
    _busy = true;
    try {
      try {
        book?.close();
      } catch (_) {}
      closed?.call();
    } finally {
      _busy = wasBusy;
      _drain();
    }
  }

  void _closedByProvider(_Lease lease, void Function() closed) {
    if (!_owns(lease)) return;
    _leases.remove(lease.ticket);
    _terminate(lease, closed);
  }

  void _dispatch(
    _Lease lease,
    void Function(ControlEvent, Object) control,
    ControlEvent event,
    Object proof,
  ) {
    if (!_owns(lease)) return;
    if (!lease.committed || _busy || !current(lease.ticket)) {
      release(lease.ticket);
      return;
    }
    try {
      control(event, proof);
      if (_owns(lease)) current(lease.ticket);
    } catch (_) {
      release(lease.ticket);
      rethrow;
    }
  }

  @override
  MobileBinding acquire(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  ) {
    final lease = _leases[ticket];
    if (lease == null || lease.receipt == null) _deny();
    final result = _run<MobileBinding>(lease, () {
      if (lease.grant != null || lease.book != null || !lease.matches(expected) ||
          !_owns(lease) || !_catalog.matches(receipt) || !_owns(lease)) _deny();
      final platformCode = platform;
      if (!_owns(lease) || !_catalog.matches(receipt) || !_owns(lease)) _deny();
      final book = NativeAddressBook(
        platform: platformCode,
        current: () => _bookCurrent(lease),
      );
      lease.book = book;
      final binding = _operations.acquire(
        ticket, receipt, expected,
        (event, proof) => _dispatch(lease, control, event, proof),
        () => _closedByProvider(lease, closed),
        book,
      );
      if (!identical(binding.book, book) || !_owns(lease) ||
          !_catalog.matches(receipt) || !_owns(lease)) _deny();
      lease.grant = binding.grant;
      return binding;
    });
    if (result == null || !_owns(lease)) _deny();
    return result;
  }

  @override
  bool current(Object ticket) {
    final lease = _leases[ticket];
    if (lease == null || _busy) return false;
    _busy = true;
    try {
      if (_live(lease)) return true;
      release(ticket);
      return false;
    } catch (_) {
      release(ticket);
      return false;
    } finally {
      _busy = false;
      _drain();
    }
  }

  @override
  bool register(NativeChatDevices raw, RestartDevicePorts ports) {
    final lease = _leases[raw.ticket];
    if (lease == null || lease.receipt == null) return false;
    return _run<bool>(lease, () {
      if (lease.ports != null || !identical(raw.grant, lease.grant) ||
          !identical(ports.ticket, lease.ticket) ||
          !identical(ports.grant, lease.grant) ||
          !_operations.register(raw, ports)) return false;
      lease.ports = ports;
      return true;
    }) ?? false;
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
    final lease = _leases[ticket];
    if (lease == null || lease.receipt == null) return false;
    final accepted = _run<bool>(lease, () {
      final ports = lease.ports;
      if (ports == null || lease.committed || !lease.matches(expected) ||
          !identical(issued.ticket, ticket) ||
          !identical(issued.grant, lease.grant) ||
          !identical(issued.device, ports.device) ||
          !_catalog.matches(receipt) || !_owns(lease)) return false;
      return _operations.commit(
        ticket, receipt, expected, issued, store, transport, parts,
      ) && _owns(lease) && _catalog.matches(receipt);
    });
    if (accepted != true || !_owns(lease)) return false;
    lease.committed = true;
    return true;
  }

  @override
  bool consumeControl(
    Object ticket,
    Object grant,
    DeviceBinding device,
    ControlEvent event,
    Object proof,
  ) {
    final lease = _leases[ticket];
    if (lease == null || lease.receipt == null || !lease.committed) return false;
    return _run<bool>(lease, () =>
        identical(grant, lease.grant) &&
        identical(device, lease.ports?.device) &&
        _operations.consumeControl(ticket, grant, device, event, proof)) ?? false;
  }

  @override
  void release(Object ticket) {
    final lease = _leases.remove(ticket);
    if (lease == null) return;
    _terminate(lease);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final leases = _leases.values.toList(growable: false);
    _leases.clear();
    final wasBusy = _busy;
    _busy = true;
    try {
      for (final lease in leases) {
        _terminate(lease);
      }
      try {
        _catalog.close();
      } catch (_) {}
    } finally {
      _busy = wasBusy;
      _drain();
    }
  }
}
