import 'active_bundle.dart' show ActiveBundle;
import 'alerts/mobile_wake.dart' show WakeAuthority;
import 'catalog_guard.dart' show CatalogGuard;
import 'contacts/native_book.dart' show NativeAddressBook;
import 'deployed_chat.dart' show DeployedChat, launchDeployedChat;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'installed_release.dart' show MobileOptions;
import 'leased_mobile.dart' show LeasedMobile, MobileOperations;
import 'leased_workspace.dart' show LeasedWorkspace;
import 'signed_workspace.dart' show WorkspaceAllocation;
import 'sync/events.dart' show EventAuthority;

typedef WorkspaceOperations = ({
  WorkspaceAllocation Function(
    Object, CatalogReceipt, void Function(ControlEvent), void Function(),
    NativeAddressBook?,
  ) allocate,
  bool Function(Object, CatalogReceipt) live,
  void Function(Object) retire,
});

/// Trusted in-process bootstrap only. Each instance transfers exclusive native
/// handles and its catalog to one deployment. Native current and owns must
/// independently verify the pinned release, signed services, hardware evidence
/// and exact live ticket and bundle. Observe must signal loss synchronously,
/// including during registration and suspension. Bind normal mobile grants to
/// the exact acquisition callbacks. Recovery never grants normal access.
/// Native close must synchronously retire even partially allocated resources.
final class PairedEntry {
  final CatalogGuard _catalog;
  final MobileOperations? _phone;
  final WorkspaceOperations? _workspace;
  final MobileOptions? _mobile;
  final bool Function() _current;
  final void Function() Function(void Function()) _observe;
  final bool Function(Object, ActiveBundle) _owns;
  final EventAuthority Function(Object, ActiveBundle) _events;
  final WakeAuthority Function(Object, ActiveBundle)? _wake;
  final void Function() _close;
  bool _used = false;

  PairedEntry({
    required CatalogGuard catalog,
    MobileOperations? phone,
    WorkspaceOperations? workspace,
    MobileOptions? mobile,
    required bool Function() current,
    required void Function() Function(void Function() revoked) observe,
    required bool Function(Object ticket, ActiveBundle bundle) owns,
    required EventAuthority Function(Object ticket, ActiveBundle bundle) events,
    WakeAuthority Function(Object ticket, ActiveBundle bundle)? wake,
    required void Function() close,
  })  : _catalog = catalog,
        _phone = phone,
        _workspace = workspace,
        _mobile = mobile,
        _current = current,
        _observe = observe,
        _owns = owns,
        _events = events,
        _wake = wake,
        _close = close;

  Future<void> startPairedChat({required Duration limit}) async {
    if (_used) throw StateError('Unavailable');
    _used = true;
    LeasedMobile? phone;
    LeasedWorkspace? workspace;
    var closed = false;

    void close() {
      if (closed) return;
      closed = true;
      try {
        phone?.close();
        workspace?.close();
      } finally {
        _catalog.close();
        _close();
      }
    }

    try {
      final platform = _catalog.platform;
      final handset = platform == 'IP' || platform == 'AN';
      final mobile = handset || platform == 'PA' || platform == 'TA';
      final operations = _workspace;
      if (limit <= Duration.zero || limit > const Duration(minutes: 1) ||
          (!handset && !const {'MC', 'WN', 'WB', 'PA', 'TA'}.contains(platform)) ||
          handset != (_phone != null) || handset == (operations != null) ||
          mobile != (_mobile != null) || mobile != (_wake != null)) {
        throw StateError('Unavailable');
      }
      if (operations == null) {
        phone = LeasedMobile(catalog: _catalog, operations: _phone!);
      } else {
        workspace = LeasedWorkspace(
          catalog: _catalog,
          allocate: operations.allocate,
          live: operations.live,
          retire: operations.retire,
        );
      }
      final release = DeployedChat(
        platform: platform,
        environment: _catalog.environment,
        origin: _catalog.origin,
        mobile: _mobile,
        phoneIssuer: phone,
        workspaceIssuer: workspace,
        current: () => !closed && _current() && _catalog.current(),
        observe: _observe,
        owns: _owns,
        events: _events,
        wake: _wake ?? (_, __) => throw StateError('Unavailable'),
        close: close,
      );
      await launchDeployedChat(release, limit: limit);
    } catch (_) {
      try {
        close();
      } catch (_) {}
      throw StateError('Unavailable');
    }
  }
}
