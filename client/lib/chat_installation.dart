import 'calls/bound_port.dart';
import 'calls/device_signaling.dart' show DeviceSignaling;
import 'calls/leg_binding.dart';
import 'chat/receipt_lookup.dart' show ReceiptLookup;
import 'contacts/controller.dart' show AddressBook;
import 'devices/exchange.dart' show DeviceExchange;
import 'features/feature_scope.dart' show FeatureSources;
import 'identity/entry_auth.dart' show EntryAuth;
import 'identity/entry_device.dart' show EntryDevice;
import 'identity/entry_edit.dart' show EntryEdit;
import 'identity/entry_logout.dart' show EntryLogout;
import 'identity/entry_pin.dart' show EntryPIN;
import 'inbox/page_request.dart' show InboxProjector;
import 'installed.dart';
import 'media/scoped_viewer.dart';
import 'media/sealed_upload.dart';
import 'messages/controller.dart' show AudioPort;
import 'restart/controller.dart' show RestartTransport, RestartVault;
import 'runtime.dart' show Components, CopySource, DeviceBinding, ProtectedPrivateData, ProtectedPrivateStore;
import 'sync/history_request.dart' show HistoryProjector;

abstract interface class ChatStore
    implements ProtectedPrivateData, ProtectedPrivateStore {}

abstract base class EntryBinding
    with EntryAuth, EntryPIN, DeviceExchange
    implements DeviceBinding {
  @override
  final EntryDevice entryDevice = EntryDevice();
}

abstract base class EntryStore
    with ReceiptLookup, EntryEdit, EntryLogout
    implements ChatStore, InboxProjector, HistoryProjector, FeatureSources, CopySource {}

abstract base class EntryCalls with DeviceSignaling implements RTDevice {}

/// Native issuers must independently authenticate all callbacks, issued leases
/// and device claims and permanently retire them on close.
typedef ChatDevices = ({
  EntryBinding device,
  EntryStore data,
  RestartVault vault,
  RestartTransport restart,
  AudioPort audio,
  AddressBook book,
  UploadDevice media,
  ViewerDevice viewer,
  EntryCalls calls,
});

final _usedCapabilities = Expando<bool>();

/// Assembles fresh capabilities. On any failure the caller owns terminal
/// cleanup of this attempt and must leave prior leases intact.
Components chatComponents(ChatDevices dev) {
  if (!identical(dev.data.editDevice, dev.device)) {
    throw StateError('Chat device mismatch');
  }
  final raw = <Object>[
    dev.device,
    dev.data,
    dev.vault,
    dev.restart,
    dev.audio,
    dev.book,
    dev.media,
    dev.viewer,
    dev.calls,
  ];
  for (final capability in raw) {
    if (_usedCapabilities[capability] == true) {
      throw StateError('Chat capability already used');
    }
  }
  for (final capability in raw) {
    _usedCapabilities[capability] = true;
  }
  return (
    device: dev.device,
    data: dev.data,
    vault: dev.vault,
    restart: dev.restart,
    audio: dev.audio,
    book: dev.book,
    media: SealedUpload(dev.media),
    viewer: ScopedViewer(dev.viewer),
    calls: BoundCallPort(dev.calls),
  );
}

/// The native factory must recheck the current verified receipt, supply fresh
/// resources and own cleanup on acquisition failure. If assembly fails after
/// acquisition, [discard] is called exactly once, including for duplicates.
/// The adapter must synchronously release only this attempt without disturbing
/// prior leases. At terminal close it must synchronously retire these device
/// capabilities and invoke the close callback.
Installation chatInstallation({
  required String platform,
  required String environment,
  required Uri origin,
  required CatalogReceipt? Function() verified,
  required ChatDevices Function(
    CatalogReceipt,
    void Function(ControlEvent),
    void Function(),
  ) acquire,
  required void Function(ChatDevices) discard,
  required Future<bool> Function(CatalogReceipt) deliver,
}) {
  return Installation(
    platform: platform,
    environment: environment,
    origin: origin,
    verified: verified,
    bind: (receipt, control, ended) {
      try {
        final dev = acquire(receipt, control, ended);
        try {
          return chatComponents(dev);
        } catch (_) {
          discard(dev);
          rethrow;
        }
      } catch (_) {
        throw StateError('Chat binding failed');
      }
    },
    deliver: deliver,
  );
}
