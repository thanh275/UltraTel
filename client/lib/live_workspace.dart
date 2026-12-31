import 'active_bundle.dart';
import 'contacts/controller.dart' show AddressBook;
import 'contacts/native_book.dart' show NativeAddressBook;
import 'installed.dart';
import 'media/scoped_viewer.dart' show ViewerDevice;
import 'media/sealed_upload.dart' show UploadDevice;
import 'messages/controller.dart' show AudioPort;
import 'paired_entry.dart' show WorkspaceOperations;
import 'restart/controller.dart' show RestartTransport, RestartVault;
import 'signed_workspace.dart' show WorkspaceAllocation;

typedef WorkspaceResources = ({
  RestartVault vault,
  RestartTransport restart,
  AudioPort audio,
  UploadDevice media,
  ViewerDevice viewer,
  AddressBook? restrictedBook,
});

/// Protected workspace host. Claim must pin trusted time, durable revision
/// floor, installation, permissions and signed grant before resource issue.
/// A restricted book cannot read OS contacts. register and owns independently
/// validate the exact native allocation, including the tablet's supplied book.
/// Control consumption verifies a unique signed event for this live ticket.
/// retire must clean partial resources without stopping anyone else's session.
typedef WorkspacePrimitives = ({
  bool Function(Object, CatalogReceipt) claim,
  bool Function(Object, CatalogReceipt) live,
  WorkspaceResources Function(Object) resources,
  bool Function(Object, CatalogReceipt, WorkspaceAllocation) register,
  bool Function(Object, ActiveBundle) owns,
  void Function() Function(
    Object,
    void Function(ControlEvent, Object),
    void Function(),
  )
  observe,
  bool Function(Object, ControlEvent, Object) consume,
  void Function(Object) retire,
});

final class _WorkspaceLease {
  _WorkspaceLease(this.ticket, this.receipt, this.closed);
  final Object ticket;
  final CatalogReceipt receipt;
  final void Function() closed;
  bool owning = false,
      checking = false,
      readingReceipt = false,
      allocating = true,
      ready = false,
      ended = false,
      dispatching = false,
      claimAttempted = false;
  void Function()? releaseInputs, detach;
  BundleInputs? inputs;
  ActiveBundle? bundle;
}

final class LiveWorkspace {
  LiveWorkspace(
    this._platform,
    this._origin,
    this._environment,
    this._current,
    this._native,
    this._make,
    this._matches,
  ) {
    if (!const {'MC', 'WN', 'WB', 'PA', 'TA'}.contains(_platform)) _deny();
  }
  final String _platform, _environment;
  final Uri _origin;
  final bool Function() _current;
  final WorkspacePrimitives _native;
  final ({BundleInputs inputs, void Function() close}) Function(
    Object,
    bool Function(),
  )
  _make;
  final bool Function(BundleInputs, ActiveBundle) _matches;
  static final _used = Expando<bool>();
  static bool _spend(Object identity) {
    if (_used[identity] == true) return false;
    _used[identity] = true;
    return true;
  }

  _WorkspaceLease? _active;
  bool _closed = false, _retiring = false;

  WorkspaceOperations get operations =>
      (allocate: _allocate, live: _live, retire: _retire);

  Never _deny() => throw StateError('Workspace admission unavailable');

  bool _receipt(CatalogReceipt value) =>
      value.grant.platform == _platform &&
      value.environment == _environment &&
      value.origin.toString() == _origin.toString() &&
      value.committedRevision > 0 &&
      value.committedRevision == value.grant.revision &&
      value.notBefore.isUtc &&
      value.expires.isUtc &&
      value.trustedNow.isUtc &&
      !value.trustedNow.isBefore(value.notBefore) &&
      value.trustedNow.isBefore(value.expires) &&
      value.grant.until?.isUtc != false &&
      !value.grant.mandatory &&
      value.grant.maintenance != 'all';

  bool _held(_WorkspaceLease lease) =>
      !_closed && !_retiring && !lease.ended && identical(lease, _active);

  bool _valid(_WorkspaceLease lease) {
    if (lease.checking || !_held(lease)) return false;
    lease.checking = true;
    try {
      return _current() &&
          _held(lease) &&
          _native.live(lease.ticket, lease.receipt) &&
          _held(lease) &&
          _current() &&
          _held(lease);
    } finally {
      lease.checking = false;
    }
  }

  bool _live(Object ticket, CatalogReceipt receipt) {
    final lease = _active;
    if (lease == null ||
        !lease.ready ||
        lease.readingReceipt ||
        lease.checking ||
        !_held(lease) ||
        !identical(ticket, lease.ticket))
      return false;
    lease.readingReceipt = true;
    try {
      return _receipt(receipt) &&
          receipt == lease.receipt &&
          receipt.grant.address.toString() ==
              lease.receipt.grant.address.toString() &&
          _valid(lease);
    } finally {
      lease.readingReceipt = false;
    }
  }

  void _lost(_WorkspaceLease lease) {
    if (!_held(lease)) return;
    lease.ended = true;
    try {
      lease.closed();
    } finally {
      _retire(lease.ticket);
    }
  }

  void _dispatch(
    _WorkspaceLease lease,
    ControlEvent event,
    Object proof,
    void Function(ControlEvent) control,
  ) {
    if (!_held(lease)) return;
    if (!lease.ready || lease.bundle == null || lease.dispatching) {
      _lost(lease);
      return;
    }
    lease.dispatching = true;
    try {
      if (!_spend(proof) || !owns(lease.ticket, lease.bundle!)) _deny();
      if (!_native.consume(lease.ticket, event, proof) || !_valid(lease))
        _deny();
      control(event);
      if (!_valid(lease)) _lost(lease);
    } catch (_) {
      _lost(lease);
    } finally {
      lease.dispatching = false;
    }
  }

  WorkspaceAllocation _allocate(
    Object ticket,
    CatalogReceipt receipt,
    void Function(ControlEvent) control,
    void Function() closed,
    NativeAddressBook? book,
  ) {
    final tablet = _platform == 'TA' || _platform == 'PA';
    if (_closed ||
        _retiring ||
        _active != null ||
        tablet != (book != null) ||
        !_spend(ticket))
      _deny();
    final lease = _WorkspaceLease(ticket, receipt, closed);
    _active = lease;
    try {
      if (!_receipt(receipt) || !_held(lease) || !_current() || !_held(lease))
        _deny();
      lease.claimAttempted = true;
      if (!_native.claim(ticket, receipt) || !_valid(lease)) _deny();
      final resources = _native.resources(ticket);
      if (!_valid(lease) ||
          tablet != (resources.restrictedBook == null) ||
          resources.restrictedBook is NativeAddressBook ||
          resources.vault.installation.isEmpty ||
          !_valid(lease))
        _deny();
      final issued = _make(ticket, () => _valid(lease));
      lease.releaseInputs = issued.close;
      if (!_valid(lease)) _deny();
      final inputs = lease.inputs = issued.inputs;
      if (tablet != (inputs.phone != null) ||
          inputs.device.platformCode != _platform ||
          !_valid(lease))
        _deny();
      final WorkspaceAllocation allocation = (
        inputs: inputs,
        vault: resources.vault,
        restart: resources.restart,
        audio: resources.audio,
        book: book ?? resources.restrictedBook!,
        media: resources.media,
        viewer: resources.viewer,
      );
      if (!_native.register(ticket, receipt, allocation) || !_valid(lease))
        _deny();
      final detach = _native.observe(
        ticket,
        (event, proof) => _dispatch(lease, event, proof, control),
        () => _lost(lease),
      );
      lease.detach = detach;
      if (!_valid(lease)) _deny();
      lease.ready = true;
      return allocation;
    } catch (_) {
      _deny();
    } finally {
      lease.allocating = false;
      if (!lease.ready || lease.ended) _retire(ticket);
    }
  }

  bool owns(Object ticket, ActiveBundle bundle) {
    final lease = _active;
    if (lease == null ||
        !lease.ready ||
        !identical(ticket, lease.ticket) ||
        lease.owning ||
        lease.checking ||
        lease.readingReceipt ||
        lease.bundle != null && !identical(bundle, lease.bundle))
      return false;
    lease.owning = true;
    try {
      final inputs = lease.inputs!;
      if (!_valid(lease) ||
          !_matches(inputs, bundle) ||
          !_valid(lease) ||
          !_native.owns(ticket, bundle) ||
          !_valid(lease) ||
          !_matches(inputs, bundle) ||
          !_valid(lease) ||
          !lease.ready)
        return false;
      lease.bundle ??= bundle;
      return identical(lease.bundle, bundle);
    } finally {
      lease.owning = false;
    }
  }

  void _retire(Object ticket) {
    final lease = _active;
    if (lease == null || !identical(lease.ticket, ticket)) return;
    lease.ended = true;
    lease.ready = false;
    // Invalidate now. A synchronous claim, make or observe may still hand
    // back a resource. Its caller drains all of them before returning.
    if (lease.allocating) return;
    _active = null;
    _retiring = true;
    lease.bundle = null;
    try {
      try {
        lease.detach?.call();
      } finally {
        try {
          lease.releaseInputs?.call();
        } finally {
          if (lease.claimAttempted) _native.retire(ticket);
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
    final lease = _active;
    if (lease != null) _retire(lease.ticket);
  }
}
