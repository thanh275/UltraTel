import 'catalog_guard.dart' show CatalogGuard;
import 'contacts/native_book.dart' show NativeAddressBook;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'signed_workspace.dart' show WorkspaceAllocation, WorkspaceIssuer;

/// The trusted embedder must verify ticket and evidence on every use, never
/// share capabilities, clean up failures before returning and synchronously
/// revoke native resources on retirement. Only authenticated embedded events
/// may enter control. The separate hostClosed callback is terminal.
final class LeasedWorkspace implements WorkspaceIssuer {
  LeasedWorkspace({
    required CatalogGuard catalog,
    required WorkspaceAllocation Function(
      Object,
      CatalogReceipt,
      void Function(ControlEvent),
      void Function(),
      NativeAddressBook?,
    ) allocate,
    required bool Function(Object, CatalogReceipt) live,
    required void Function(Object) retire,
  }) : _catalog = catalog,
       _allocate = allocate,
       _live = live,
       _retire = retire {
    if (!const {'MC', 'WN', 'PA', 'TA', 'WB'}.contains(platform)) {
      throw StateError('Unsupported workspace platform');
    }
  }

  final CatalogGuard _catalog;
  final WorkspaceAllocation Function(
    Object,
    CatalogReceipt,
    void Function(ControlEvent),
    void Function(),
    NativeAddressBook?,
  ) _allocate;
  final bool Function(Object, CatalogReceipt) _live;
  final void Function(Object) _retire;
  final _attempted = Expando<bool>();
  Object? _ticket;
  CatalogReceipt? _receipt;
  NativeAddressBook? _book;
  void Function(ControlEvent)? _control;
  void Function()? _closed;
  bool _stopped = false, _ready = false, _checking = false;
  bool _dispatching = false, _ending = false, _allocated = false;
  int _depth = 0;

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

  bool _owns(Object ticket) =>
      !_stopped && !_ending && identical(_ticket, ticket);

  void _end(Object ticket, {bool notify = true}) {
    if (!identical(_ticket, ticket) || _ending) return;
    _ending = true;
    _ready = false;
    _receipt = null;
    _control = null;
    if (!notify) _closed = null;
    final book = _book;
    _book = null;
    try {
      book?.close();
    } catch (_) {}
    _drain();
  }

  void _drain() {
    if (!_ending || _depth != 0) return;
    final ticket = _ticket!;
    final closed = _closed;
    _closed = null;
    _depth++;
    try {
      if (_allocated) {
        try {
          _retire(ticket);
        } catch (_) {
          _stopped = true;
          try {
            _catalog.close();
          } catch (_) {}
        }
      }
      try {
        closed?.call();
      } catch (_) {}
    } finally {
      _depth--;
      _allocated = false;
      _ticket = null;
      _ending = false;
    }
  }

  bool _check(Object ticket, CatalogReceipt receipt) {
    if (!_owns(ticket)) return false;
    if (_checking) {
      _end(ticket);
      return false;
    }
    _checking = true;
    _depth++;
    try {
      if (_catalog.matches(receipt) &&
          _owns(ticket) &&
          _live(ticket, receipt) &&
          _owns(ticket) &&
          _catalog.matches(receipt) &&
          _owns(ticket)) {
        return true;
      }
      _end(ticket);
      return false;
    } catch (_) {
      _end(ticket);
      return false;
    } finally {
      _checking = false;
      _depth--;
      _drain();
    }
  }

  @override
  bool current(Object ticket, CatalogReceipt receipt) {
    if (!_owns(ticket)) return false;
    final original = _receipt!;
    if (!_ready ||
        receipt != original ||
        receipt.origin.toString() != original.origin.toString() ||
        receipt.grant.address.toString() != original.grant.address.toString() ||
        receipt.grant.until?.isUtc != original.grant.until?.isUtc ||
        !receipt.trustedNow.isUtc ||
        !receipt.notBefore.isUtc ||
        !receipt.expires.isUtc) {
      _end(ticket);
      return false;
    }
    return _check(ticket, original);
  }

  void _event(Object ticket, ControlEvent event) {
    if (!_owns(ticket)) return;
    if (!_ready || _checking || _dispatching) {
      _end(ticket);
      return;
    }
    _dispatching = true;
    _depth++;
    try {
      final receipt = _receipt!;
      if (!_check(ticket, receipt)) return;
      _control!(event);
      if (_owns(ticket)) _check(ticket, receipt);
    } catch (_) {
      _end(ticket);
    } finally {
      _dispatching = false;
      _depth--;
      _drain();
    }
  }

  @override
  WorkspaceAllocation issue(
    Object ticket,
    CatalogReceipt receipt,
    void Function(ControlEvent) control,
    void Function() closed,
  ) {
    final attempted = _attempted[ticket] == true;
    _attempted[ticket] = true;
    final active = _ticket;
    if (active != null && _depth != 0) _end(active);
    if (_stopped || attempted || active != null) {
      throw StateError('Workspace unavailable');
    }
    _ticket = ticket;
    _receipt = receipt;
    _control = control;
    _closed = closed;
    _depth++;
    try {
      if (!_catalog.matches(receipt) || !_owns(ticket)) {
        throw StateError('Workspace grant mismatch');
      }
      final target = platform;
      if (!_owns(ticket)) throw StateError('Workspace unavailable');
      final book = target == 'PA' || target == 'TA'
          ? NativeAddressBook(
              platform: target,
              current: () =>
                  _owns(ticket) &&
                  identical(_receipt, receipt) &&
                  _ready &&
                  current(ticket, receipt) &&
                  _owns(ticket) &&
                  identical(_receipt, receipt) &&
                  _ready,
            )
          : null;
      _book = book;
      _allocated = true;
      final allocation = _allocate(
        ticket,
        receipt,
        (event) => _event(ticket, event),
        () => _end(ticket),
        book,
      );
      if ((book != null && !identical(allocation.book, book)) ||
          !_check(ticket, receipt)) {
        throw StateError('Workspace unavailable');
      }
      _ready = true;
      return allocation;
    } catch (_) {
      _end(ticket);
      rethrow;
    } finally {
      _depth--;
      _drain();
    }
  }

  @override
  void release(Object ticket) => _end(ticket, notify: false);

  void close() {
    if (_stopped) return;
    _stopped = true;
    final ticket = _ticket;
    _depth++;
    try {
      if (ticket != null) _end(ticket);
      try {
        _catalog.close();
      } catch (_) {}
    } finally {
      _depth--;
      _drain();
    }
  }
}
