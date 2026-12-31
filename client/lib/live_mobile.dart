import 'active_bundle.dart';
import 'chat/active_store.dart' show ActiveStore;
import 'contacts/native_book.dart';
import 'identity/entry_device.dart';
import 'identity/sealed_entry_vault.dart' show VaultTransactions;
import 'installed.dart';
import 'leased_mobile.dart' show MobileOperations;
import 'media/scoped_viewer.dart' show ViewerDevice;
import 'media/sealed_upload.dart' show UploadDevice;
import 'messages/controller.dart' show AudioPort;
import 'native_chat.dart' show NativeChatDevices;
import 'restart/controller.dart' show RestartVault;
import 'restart_authority.dart' show RestartDevicePorts;
import 'restart_host.dart' show RestartSnapshot;
import 'restart_reconnect.dart'
    show R2Fence, R2ProtectedRestart, R2RestartReconnect;
import 'restart_store.dart' show R2VaultScope;
import 'runtime.dart' show Components, DeviceBinding;
import 'signed_mobile.dart' show MobileBinding, MobileRecovery;

typedef MobileResources = ({
  Object grant,
  RestartVault vault,
  VaultTransactions transactions,
  AudioPort audio,
  UploadDevice media,
  ViewerDevice viewer,
});

/// The compiled IP/AN provider owns the durable ledger. claim records a
/// unique ticket before allocation and rechecks the independent pin, signed
/// receipt, trusted UTC and snapshot under lock. Recovery is lookup-only.
/// register authenticates each wrapper's native origin. redeem is a bounded,
/// synchronous, one-attempt durable CAS over these identities and the exact
/// restart store and transport, with no callbacks or allocation inside CAS.
/// retire covers partial claims and invalidates all native authority immediately.
typedef MobilePrimitives = ({
  RestartSnapshot? Function() inspect,
  bool Function(Object, R2VaultScope, RestartSnapshot, CatalogReceipt?) claim,
  bool Function(Object, R2VaultScope) live,
  ({RestartVault vault, VaultTransactions transactions}) Function(
    Object,
    RestartSnapshot,
  )
  recovery,
  MobileResources Function(Object, CatalogReceipt, RestartSnapshot) resources,
  void Function() Function(
    Object,
    void Function(ControlEvent, Object),
    void Function(),
  )
  observe,
  bool Function(
    Object,
    MobileResources,
    BundleInputs,
    NativeChatDevices,
    RestartDevicePorts,
  )
  register,
  bool Function(
    Object,
    CatalogReceipt,
    RestartSnapshot,
    RestartDevicePorts,
    R2ProtectedRestart,
    R2RestartReconnect,
    Components,
  )
  redeem,
  bool Function(Object, Object, DeviceBinding, ControlEvent, Object) consume,
  bool Function(Object, Object, ActiveBundle) owns,
  void Function(Object) retire,
});

enum _Phase {
  claiming,
  ready,
  recovery,
  allocating,
  raw,
  registering,
  registered,
  redeeming,
  active,
  retired,
}

final class _Lease {
  _Lease(this.ticket, this.scope, this.snapshot, this.receipt);
  final Object ticket;
  final R2VaultScope scope;
  final RestartSnapshot snapshot;
  final CatalogReceipt? receipt;
  _Phase phase = _Phase.claiming;
  MobileResources? resources;
  NativeAddressBook? book;
  BundleInputs? inputs;
  NativeChatDevices? raw;
  RestartDevicePorts? ports;
  void Function()? releaseInputs, detach, terminal;
  Object? proof;
  ControlEvent? event;
  int inFlight = 0;
  bool checking = false,
      owning = false,
      dispatching = false,
      authenticated = false,
      announced = false,
      claimAttempted = false;

  bool matches(RestartSnapshot s) {
    final p = snapshot.pending, q = s.pending;
    return identical(snapshot.session, s.session) &&
        identical(snapshot.revision, s.revision) &&
        snapshot.installation == s.installation &&
        snapshot.fence == s.fence &&
        snapshot.attempted == s.attempted &&
        (p == null
            ? q == null
            : q != null &&
                  p.install == q.install &&
                  p.operation == q.operation &&
                  p.origin == q.origin &&
                  p.device == q.device &&
                  p.oldAccount == q.oldAccount &&
                  p.generation == q.generation &&
                  p.pinEpoch == q.pinEpoch);
  }
}

final class LiveMobile {
  LiveMobile(
    this._platform,
    this._origin,
    this._environment,
    this._current,
    this._native,
    this._make,
    this._matches,
  ) {
    if (!const {'IP', 'AN'}.contains(_platform)) _deny();
  }
  final String _platform, _environment;
  final Uri _origin;
  final bool Function() _current;
  final MobilePrimitives _native;
  final ({BundleInputs inputs, void Function() close}) Function(
    Object,
    bool Function(),
  )
  _make;
  final bool Function(BundleInputs, ActiveBundle) _matches;
  static final _spent = Expando<bool>();
  _Lease? _lease;
  bool _closed = false, _retiring = false, _inspecting = false;

  static bool _spend(Object identity) {
    if (_spent[identity] == true) return false;
    _spent[identity] = true;
    return true;
  }

  MobileOperations get operations => (
    inspect: _inspect,
    begin: _begin,
    recover: _recover,
    acquire: _acquire,
    current: _ticketLive,
    register: _register,
    commit: _commit,
    consumeControl: _consume,
    release: _release,
  );

  Never _deny() => throw StateError('Mobile admission unavailable');
  bool _held(_Lease lease) =>
      !_closed &&
      !_retiring &&
      identical(lease, _lease) &&
      lease.phase != _Phase.retired &&
      !lease.announced;

  // Only the outermost frame can detach listeners and retire the ticket.
  // Reentrant loss is visible immediately, even if there is no caller on the
  // stack other than a native terminal callback.
  T _during<T>(_Lease lease, T Function() action) {
    ++lease.inFlight;
    try {
      return action();
    } finally {
      --lease.inFlight;
      if (lease.inFlight == 0) _drain(lease);
    }
  }

  // An attempted transition is never retried, even if an observer throws.
  bool _transition(_Lease lease, bool Function() advance) =>
      _during<bool>(lease, () {
        var accepted = false;
        try {
          accepted = _held(lease) && advance() && _held(lease);
          return accepted;
        } finally {
          if (!accepted) _lost(lease);
        }
      });

  bool _rejectSample(_Lease lease) {
    _lost(lease);
    return false;
  }

  bool _live(_Lease lease) =>
      _sample(lease, () => _native.live(lease.ticket, lease.scope));

  bool _sample(_Lease lease, bool Function() check) {
    if (!_held(lease)) return false;
    // The private make predicate may run during _matches, but it may
    // never recursively reenter a liveness sample already in progress.
    if (lease.checking) return _rejectSample(lease);
    return _during<bool>(lease, () {
      final phase = lease.phase;
      bool same() => _held(lease) && phase == lease.phase;
      lease.checking = true;
      var valid = false;
      try {
        valid =
            _current() && same() && check() && same() && _current() && same();
        return valid;
      } catch (_) {
        return false;
      } finally {
        lease.checking = false;
        if (!valid) _lost(lease);
      }
    });
  }

  _Lease? _observer(Object ticket) {
    final lease = _lease;
    if (lease == null || !_held(lease)) return null;
    // A nested public probe destroys the outer sample even if the probe
    // presents another ticket. An unrelated idle ticket owns nothing.
    if (lease.owning || lease.checking) {
      _lost(lease);
      return null;
    }
    return identical(lease.ticket, ticket) ? lease : null;
  }

  bool _ticketLive(Object ticket) {
    final lease = _observer(ticket);
    if (lease == null) return false;
    if (lease.phase == _Phase.claiming) return _rejectSample(lease);
    return _live(lease);
  }

  _Lease _require(Object ticket, _Phase phase) {
    final lease = _lease;
    if (lease == null ||
        !identical(lease.ticket, ticket) ||
        lease.phase != phase ||
        !_held(lease))
      _deny();
    return lease;
  }

  static bool _valid(RestartSnapshot value) {
    final pending = value.pending;
    return value.installation.isNotEmpty &&
        value.fence != R2Fence.terminal &&
        (value.fence == R2Fence.dispatched) == value.attempted &&
        (pending == null
            ? value.fence == null && !value.attempted
            : value.fence != null && pending.matches(value.installation));
  }

  RestartSnapshot? _inspect() {
    if (_closed || _retiring) return null;
    final lease = _lease;
    if (_inspecting || lease != null && (lease.owning || lease.checking)) {
      if (lease != null) _lost(lease);
      return null;
    }
    _inspecting = true;
    try {
      if (lease == null) {
        if (!_current() || _closed) return null;
        final snapshot = _native.inspect();
        return !_closed &&
                snapshot != null &&
                _valid(snapshot) &&
                !_closed &&
                _current() &&
                !_closed
            ? snapshot
            : null;
      }
      // An inspection observes the same authority as current(). Count the
      // entire read, including both authority probes. The initial snapshot
      // precedes native claim, so it cannot require a native live handle.
      RestartSnapshot? snapshot;
      final valid = _sample(lease, () {
        final next = _native.inspect();
        if (!_held(lease) || next == null || !_valid(next)) return false;
        snapshot = next;
        return true;
      });
      return valid ? snapshot : null;
    } finally {
      _inspecting = false;
    }
  }

  bool _validReceipt(CatalogReceipt value) =>
      value.grant.platform == _platform &&
      value.origin.toString() == _origin.toString() &&
      value.environment == _environment &&
      value.notBefore.isUtc &&
      value.expires.isUtc &&
      value.trustedNow.isUtc &&
      !value.trustedNow.isBefore(value.notBefore) &&
      value.trustedNow.isBefore(value.expires) &&
      value.committedRevision == value.grant.revision &&
      value.committedRevision > 0 &&
      !value.grant.mandatory &&
      value.grant.maintenance != 'all';

  bool _matchesReceipt(_Lease lease, CatalogReceipt value) {
    final saved = lease.receipt;
    return saved != null &&
        _validReceipt(value) &&
        saved == value &&
        saved.grant.address.toString() == value.grant.address.toString() &&
        saved.grant.until?.isUtc == value.grant.until?.isUtc;
  }

  bool _begin(
    Object ticket,
    R2VaultScope scope,
    RestartSnapshot expected,
    CatalogReceipt? receipt,
  ) {
    if (_closed ||
        _retiring ||
        _lease != null ||
        _inspecting ||
        !_spend(ticket))
      return false;
    final lease = _Lease(ticket, scope, expected, receipt);
    _lease = lease;
    return _transition(lease, () {
      final recover =
          expected.attempted || expected.fence == R2Fence.dispatched;
      if (!_valid(expected) ||
          (scope == R2VaultScope.recovery) != recover ||
          recover != (receipt == null) ||
          receipt != null && !_validReceipt(receipt) ||
          !_held(lease))
        return false;
      final snapshot = _inspect();
      if (snapshot == null || !lease.matches(snapshot) || !_held(lease))
        return false;
      lease.claimAttempted = true;
      if (!_native.claim(ticket, scope, expected, receipt) || !_live(lease))
        return false;
      lease.phase = _Phase.ready;
      return true;
    });
  }

  T _issue<T>(_Lease lease, T Function() allocate) => _during<T>(lease, () {
    var delivered = false;
    try {
      if (!_held(lease)) _deny();
      final result = allocate();
      if (!_held(lease)) _deny();
      delivered = true;
      return result;
    } finally {
      if (!delivered) _lost(lease);
    }
  });

  MobileRecovery _recover(Object ticket, RestartSnapshot snapshot) {
    final lease = _require(ticket, _Phase.ready);
    lease.phase = _Phase.recovery;
    return _issue<MobileRecovery>(lease, () {
      if (lease.scope != R2VaultScope.recovery ||
          !_live(lease) ||
          !lease.matches(snapshot) ||
          !_live(lease))
        _deny();
      final resources = _native.recovery(ticket, snapshot);
      if (!_live(lease) ||
          resources.vault.installation != snapshot.installation ||
          !_live(lease))
        _deny();
      return (
        device: EntryDevice(),
        vault: resources.vault,
        transactions: resources.transactions,
      );
    });
  }

  void _lost(_Lease lease) => _finish(lease, notify: true);

  void _finish(_Lease lease, {required bool notify}) {
    if (!identical(lease, _lease) || lease.announced) return;
    lease.announced = true;
    final terminal = lease.terminal;
    lease.terminal = null;
    _during<void>(lease, () {
      if (notify) terminal?.call();
    });
  }

  void _dispatch(
    _Lease lease,
    ControlEvent event,
    Object proof,
    void Function(ControlEvent, Object) control,
  ) {
    if (!_held(lease)) return;
    _during<void>(lease, () {
      if (lease.phase != _Phase.active ||
          lease.dispatching ||
          lease.owning ||
          lease.checking) {
        _lost(lease);
        return;
      }
      lease.dispatching = true;
      try {
        lease.authenticated = false;
        if (identical(lease.ticket, proof) ||
            identical(lease.resources?.grant, proof) ||
            !_spend(proof) ||
            !_live(lease))
          _deny();
        lease.proof = proof;
        lease.event = event;
        control(event, proof);
        if (!lease.authenticated || lease.proof != null || !_live(lease)) {
          _lost(lease);
        }
      } catch (_) {
        _lost(lease);
      } finally {
        lease.proof = null;
        lease.event = null;
        lease.authenticated = false;
        lease.dispatching = false;
      }
    });
  }

  MobileBinding _acquire(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot snapshot,
    void Function(ControlEvent, Object) control,
    void Function() closed,
    NativeAddressBook book,
  ) {
    final lease = _lease;
    if (lease == null ||
        !identical(lease.ticket, ticket) ||
        lease.phase != _Phase.ready ||
        lease.scope != R2VaultScope.binding ||
        !_held(lease))
      _deny();
    // The first liveness sample can itself report terminal loss. Install
    // the owner before sampling and keep the entire acquisition counted.
    lease.terminal = closed;
    lease.phase = _Phase.allocating;
    return _issue<MobileBinding>(lease, () {
      if (!_live(lease) ||
          !_matchesReceipt(lease, receipt) ||
          !lease.matches(snapshot) ||
          !_live(lease))
        _deny();
      final resources = _native.resources(ticket, receipt, snapshot);
      // Claim the returned identity before any external getter or callback.
      if (!_spend(resources.grant) ||
          !_live(lease) ||
          resources.vault.installation != snapshot.installation ||
          !_live(lease))
        _deny();
      lease.resources = resources;
      lease.book = book;
      // ActiveBundle.matchesInputs calls this private liveness dependency.
      // It cannot begin a public ownership check or access any mobile grant.
      final created = _make(ticket, () => _live(lease));
      lease.releaseInputs = created.close;
      if (!_live(lease)) _deny();
      final inputs = lease.inputs = created.inputs;
      if (inputs.phone == null ||
          inputs.device.platformCode != _platform ||
          !_live(lease))
        _deny();
      final detach = _native.observe(
        ticket,
        (event, proof) => _dispatch(lease, event, proof, control),
        () => _lost(lease),
      );
      lease.detach = detach;
      if (!_live(lease)) _deny();
      lease.phase = _Phase.raw;
      return (
        grant: resources.grant,
        inputs: inputs,
        vault: resources.vault,
        transactions: resources.transactions,
        audio: resources.audio,
        book: book,
        media: resources.media,
        viewer: resources.viewer,
      );
    });
  }

  bool _register(NativeChatDevices raw, RestartDevicePorts ports) {
    final lease = _require(raw.ticket, _Phase.raw);
    return _transition(lease, () {
      lease.phase = _Phase.registering;
      if (!_live(lease)) return false;
      final resources = lease.resources!;
      final data = raw.data;
      if (data is! ActiveStore ||
          !identical(data.editDevice, raw.device) ||
          !identical(data.projections, lease.inputs!.views) ||
          !identical(data.actions, lease.inputs!.actions) ||
          !identical(raw.grant, resources.grant) ||
          !identical(raw.book, lease.book) ||
          !identical(raw.vault, resources.vault) ||
          !identical(raw.audio, resources.audio) ||
          !identical(raw.media, resources.media) ||
          !identical(raw.viewer, resources.viewer) ||
          !identical(raw.source.transport.device, raw.device.entryDevice) ||
          !identical(ports.ticket, raw.ticket) ||
          !identical(ports.grant, raw.grant) ||
          !identical(ports.source, raw.source) ||
          !identical(ports.device, raw.device) ||
          !identical(ports.data, data) ||
          !identical(ports.vault, raw.vault) ||
          !identical(ports.audio, raw.audio) ||
          !identical(ports.book, raw.book) ||
          !_held(lease) ||
          !raw.source.live(raw.ticket) ||
          !_live(lease) ||
          !_native.register(raw.ticket, resources, lease.inputs!, raw, ports) ||
          !_live(lease) ||
          !raw.source.live(raw.ticket) ||
          !_live(lease))
        return false;
      lease.raw = raw;
      lease.ports = ports;
      lease.phase = _Phase.registered;
      return true;
    });
  }

  bool _commit(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot snapshot,
    RestartDevicePorts ports,
    R2ProtectedRestart store,
    R2RestartReconnect transport,
    Components parts,
  ) {
    final lease = _require(ticket, _Phase.registered);
    return _transition(lease, () {
      lease.phase = _Phase.redeeming;
      if (!_live(lease)) return false;
      final saved = lease.ports!;
      if (!_matchesReceipt(lease, receipt) ||
          !lease.matches(snapshot) ||
          snapshot.attempted ||
          snapshot.fence == R2Fence.dispatched ||
          snapshot.fence == R2Fence.terminal ||
          !identical(saved.ticket, ticket) ||
          !identical(ports.ticket, ticket) ||
          !identical(ports.grant, saved.grant) ||
          !identical(ports.source, saved.source) ||
          !identical(ports.device, saved.device) ||
          !identical(ports.data, saved.data) ||
          !identical(ports.vault, saved.vault) ||
          !identical(ports.book, saved.book) ||
          !identical(ports.audio, saved.audio) ||
          !identical(ports.media, saved.media) ||
          !identical(ports.viewer, saved.viewer) ||
          !identical(ports.calls, saved.calls) ||
          !identical(parts.device, saved.device) ||
          !identical(parts.data, saved.data) ||
          !identical(parts.vault, saved.vault) ||
          !identical(parts.book, saved.book) ||
          !identical(parts.audio, saved.audio) ||
          !identical(parts.media, saved.media) ||
          !identical(parts.viewer, saved.viewer) ||
          !identical(parts.calls, saved.calls) ||
          !identical(parts.restart, transport) ||
          !_held(lease) ||
          !ports.source.live(ticket) ||
          !_held(lease) ||
          !store.live ||
          !_held(lease) ||
          store.installation != snapshot.installation ||
          !_live(lease))
        return false;
      if (!_native.redeem(
            ticket,
            receipt,
            snapshot,
            ports,
            store,
            transport,
            parts,
          ) ||
          !_live(lease) ||
          !ports.source.live(ticket) ||
          !_held(lease) ||
          !store.live ||
          !_held(lease) ||
          store.installation != snapshot.installation ||
          !_live(lease))
        return false;
      lease.phase = _Phase.active;
      return true;
    });
  }

  bool _consume(
    Object ticket,
    Object grant,
    DeviceBinding device,
    ControlEvent event,
    Object proof,
  ) {
    final lease = _lease;
    if (lease == null ||
        !_held(lease) ||
        lease.owning ||
        lease.checking ||
        !identical(ticket, lease.ticket) ||
        lease.phase != _Phase.active ||
        !lease.dispatching ||
        lease.authenticated ||
        !identical(lease.proof, proof) ||
        !identical(lease.event, event) ||
        !identical(lease.ports?.grant, grant) ||
        !identical(lease.ports?.device, device)) {
      return false;
    }
    // No external observer can consume this event while liveness is sampled.
    lease.proof = null;
    lease.event = null;
    return _transition(lease, () {
      if (!_live(lease) ||
          !_native.consume(ticket, grant, device, event, proof) ||
          !_live(lease)) {
        return false;
      }
      lease.authenticated = true;
      return true;
    });
  }

  bool owns(Object ticket, ActiveBundle bundle) {
    final lease = _observer(ticket);
    if (lease == null) return false;
    return _during<bool>(lease, () {
      lease.owning = true;
      var authorized = false;
      try {
        if (lease.phase != _Phase.active ||
            !identical(lease.raw?.device, bundle.device) ||
            !identical(lease.raw?.data, bundle.data) ||
            !identical(lease.raw?.calls, bundle.calls))
          return false;
        final inputs = lease.inputs!;
        final grant = lease.resources!.grant;
        authorized =
            _live(lease) &&
            _matches(inputs, bundle) &&
            _live(lease) &&
            _native.owns(ticket, grant, bundle) &&
            _live(lease) &&
            _matches(inputs, bundle) &&
            _live(lease) &&
            identical(grant, lease.resources?.grant) &&
            lease.phase == _Phase.active;
        return authorized;
      } catch (_) {
        return false;
      } finally {
        lease.owning = false;
        if (!authorized) _lost(lease);
      }
    });
  }

  void _release(Object ticket) {
    final lease = _lease;
    if (lease == null || !identical(ticket, lease.ticket)) return;
    _finish(lease, notify: false);
  }

  void _drain(_Lease lease) {
    if (!identical(_lease, lease) || !lease.announced || lease.inFlight != 0)
      return;
    _lease = null;
    _retiring = true;
    lease.phase = _Phase.retired;
    try {
      try {
        lease.detach?.call();
      } finally {
        try {
          lease.releaseInputs?.call();
        } finally {
          if (lease.claimAttempted) _native.retire(lease.ticket);
        }
      }
    } catch (_) {
      _closed = true;
      _deny();
    } finally {
      _retiring = false;
    }
  }

  void close() {
    _closed = true;
    final lease = _lease;
    if (lease != null) _lost(lease);
  }
}
