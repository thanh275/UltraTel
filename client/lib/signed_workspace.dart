import 'active_bundle.dart';
import 'chat_installation.dart' show ChatDevices;
import 'contacts/controller.dart' show AddressBook;
import 'identity/phone_install.dart' show PhoneInstallation;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'media/scoped_viewer.dart' show ViewerDevice;
import 'media/sealed_upload.dart' show UploadDevice;
import 'messages/controller.dart' show AudioPort;
import 'restart/controller.dart' show RestartTransport, RestartVault;
import 'workspace_entry.dart' show WorkspaceSource;

typedef WorkspaceStart = void Function() Function(
  Object ticket,
  ActiveBundle bundle,
);

typedef WorkspaceAllocation = ({
  BundleInputs inputs,
  RestartVault vault,
  RestartTransport restart,
  AudioPort audio,
  AddressBook book,
  UploadDevice media,
  ViewerDevice viewer,
});

/// Native code independently verifies the signed catalog, trusted time and
/// durable revision floor through commit, including at issue and handoff.
/// Bind each ticket to its exact receipt and fresh capabilities. Deliver only
/// authenticated events while live and signal terminal close synchronously.
/// Release must be bounded, synchronous and idempotent even after partial issue.
abstract interface class WorkspaceIssuer {
  String get platform;
  String get environment;
  Uri get origin;
  CatalogReceipt? verifyAndCommit();
  CatalogReceipt? readBack();
  Future<bool> handoffExact(CatalogReceipt receipt, String url);
  WorkspaceAllocation issue(
    Object ticket,
    CatalogReceipt receipt,
    void Function(ControlEvent) control,
    void Function() closed,
  );
  bool current(Object ticket, CatalogReceipt receipt);
  void release(Object ticket);
}

final class SignedWorkspace implements WorkspaceSource {
  SignedWorkspace(
    WorkspaceIssuer issuer,
    PhoneInstallation? installation,
    WorkspaceStart start,
  ) : _issuer = issuer,
      _installation = installation,
      _start = start,
      platform = issuer.platform,
      environment = issuer.environment,
      origin = issuer.origin {
    final tablet = platform == 'PA' || platform == 'TA';
    if ((!tablet && !const {'MC', 'WN', 'WB'}.contains(platform)) ||
        tablet != (installation != null) ||
        environment.isEmpty ||
        environment.trim() != environment ||
        !_fixed()) {
      throw StateError('Invalid workspace configuration');
    }
  }

  final WorkspaceIssuer _issuer;
  final PhoneInstallation? _installation;
  final WorkspaceStart _start;
  @override
  final String platform;
  @override
  final String environment;
  @override
  final Uri origin;

  static final _claimed = Expando<bool>();
  Object? _ticket;
  ActiveBundle? _bundle;
  void Function()? _retire;
  bool _acquiring = false;

  bool _fixed() {
    if (_issuer.platform != platform || _issuer.environment != environment) {
      return false;
    }
    final value = _issuer.origin;
    return value == origin && value.toString() == origin.toString();
  }

  bool _matches(CatalogReceipt receipt) =>
      receipt.grant.platform == platform &&
      receipt.environment == environment &&
      receipt.origin == origin &&
      receipt.origin.toString() == origin.toString();

  CatalogReceipt? _read(CatalogReceipt? Function() read) {
    if (!_fixed()) return null;
    final receipt = read();
    return receipt != null && _matches(receipt) && _fixed() ? receipt : null;
  }

  @override
  CatalogReceipt? verifyAndCommit() => _read(_issuer.verifyAndCommit);

  @override
  CatalogReceipt? readBack() => _read(_issuer.readBack);

  @override
  ChatDevices acquire(
    CatalogReceipt receipt,
    void Function(ControlEvent) control,
    void Function() ended,
  ) {
    if (_acquiring || _ticket != null) {
      throw StateError('Workspace already active');
    }
    _acquiring = true;
    final ticket = Object();
    _ticket = ticket;
    ActiveBundle? bundle;
    void Function()? detach;
    var retired = false;
    var ready = false;
    var checking = false;

    bool owns() => !retired && identical(_ticket, ticket);

    void cleanup(void Function()? action) {
      try {
        action?.call();
      } catch (_) {}
    }

    void close({bool notify = false}) {
      if (!owns()) return;
      retired = true;
      ready = false;
      _retire = null;
      _bundle = null;
      cleanup(detach);
      cleanup(bundle?.close);
      cleanup(() => _issuer.release(ticket));
      if (notify) cleanup(ended);
      if (identical(_ticket, ticket)) _ticket = null;
    }

    bool current() {
      if (!owns() || checking) return false;
      checking = true;
      try {
        return _matches(receipt) &&
            _fixed() &&
            owns() &&
            _issuer.current(ticket, receipt) &&
            owns() &&
            _fixed() &&
            owns();
      } catch (_) {
        return false;
      } finally {
        checking = false;
      }
    }

    void requireCurrent() {
      if (!current()) throw StateError('Workspace unavailable');
    }

    void onControl(ControlEvent event) {
      if (!owns()) return;
      if (!ready || !current()) {
        close(notify: true);
        return;
      }
      try {
        control(event);
      } catch (_) {
        close(notify: true);
        return;
      }
      if (owns() && !current()) close(notify: true);
    }

    try {
      if (!_matches(receipt) || !_fixed() || !owns()) {
        throw StateError('Workspace grant mismatch');
      }
      final allocation = _issuer.issue(
        ticket,
        receipt,
        onControl,
        () => close(notify: true),
      );
      requireCurrent();
      final capabilities = Set<Object>.identity()
        ..add(allocation.vault)
        ..add(allocation.restart)
        ..add(allocation.audio)
        ..add(allocation.book)
        ..add(allocation.media)
        ..add(allocation.viewer);
      for (final capability in capabilities) {
        if (_claimed[capability] == true) {
          throw StateError('Workspace capability already claimed');
        }
      }
      for (final capability in capabilities) {
        _claimed[capability] = true;
      }
      final active = ActiveBundle(
        allocation.inputs,
        platform,
        environment,
        _installation,
        current,
      );
      if (!owns()) {
        cleanup(active.close);
        throw StateError('Workspace closed during acquisition');
      }
      bundle = active;
      requireCurrent();
      final stop = _start(ticket, active);
      if (!owns()) {
        cleanup(stop);
        throw StateError('Workspace closed during activation');
      }
      detach = stop;
      requireCurrent();
      final ChatDevices devices = (
        device: active.device,
        data: active.data,
        vault: allocation.vault,
        restart: allocation.restart,
        audio: allocation.audio,
        book: allocation.book,
        media: allocation.media,
        viewer: allocation.viewer,
        calls: active.calls,
      );
      _bundle = active;
      _retire = () => close();
      ready = true;
      return devices;
    } catch (_) {
      close();
      rethrow;
    } finally {
      _acquiring = false;
    }
  }

  @override
  void discard(ChatDevices devices) {
    if (identical(_bundle?.device, devices.device)) _retire?.call();
  }

  @override
  Future<bool> handoffExact(CatalogReceipt receipt, String url) async {
    bool valid() =>
        _fixed() &&
        _matches(receipt) &&
        receipt.grant.update &&
        receipt.grant.address.toString() == url;
    try {
      if (!valid()) return false;
      final accepted = await _issuer.handoffExact(receipt, url);
      return accepted && valid();
    } catch (_) {
      return false;
    }
  }
}
