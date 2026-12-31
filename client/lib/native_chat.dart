import 'calls/bound_port.dart' show BoundCallPort;
import 'chat_installation.dart' show EntryBinding, EntryCalls, EntryStore;
import 'contacts/controller.dart' show AddressBook;
import 'identity/entry_vault.dart' show EntryVault;
import 'installed.dart' show CatalogReceipt, ControlEvent;
import 'media/scoped_viewer.dart' show ScopedViewer, ViewerDevice;
import 'media/sealed_upload.dart' show SealedUpload, UploadDevice;
import 'messages/controller.dart' show AudioPort;
import 'restart/controller.dart' show RestartVault;
import 'restart_authority.dart'
    show RestartDevicePorts, RestartNativeSource, startRestartAuthority;
import 'restart_host.dart' show RestartSnapshot;

typedef NativeChatDevices = ({
  Object ticket,
  Object grant,
  EntryVault source,
  EntryBinding device,
  EntryStore data,
  RestartVault vault,
  AudioPort audio,
  AddressBook book,
  UploadDevice media,
  ViewerDevice viewer,
  EntryCalls calls,
});

final _issuedCapabilities = Expando<bool>();

/// For trusted IP/AN native issue only. Native must already own and have
/// registered the ticket before entering. Registration must synchronously
/// bind the exact raw and wrapped capabilities to its protected lease.
/// Commit must recheck those identities against the same live ticket and
/// grant. Native owns release of every failed attempt, including incomplete
/// issue, without disturbing earlier leases. Only the authority creates the
/// restart transport.
RestartDevicePorts prepareNativeChat(
  Object ticket,
  NativeChatDevices raw,
  bool Function(NativeChatDevices, RestartDevicePorts) register,
) {
  try {
    if (!identical(ticket, raw.ticket) ||
        !raw.source.live(ticket) ||
        !identical(raw.data.editDevice, raw.device)) {
      throw StateError('Native chat unavailable');
    }
    final capabilities = <Object>[
      raw.ticket,
      raw.grant,
      raw.source,
      raw.device,
      raw.data,
      raw.vault,
      raw.audio,
      raw.book,
      raw.media,
      raw.viewer,
      raw.calls,
    ];
    for (final capability in capabilities) {
      if (_issuedCapabilities[capability] == true) {
        throw StateError('Native chat unavailable');
      }
    }
    for (final capability in capabilities) {
      _issuedCapabilities[capability] = true;
    }
    final RestartDevicePorts ports = (
      ticket: raw.ticket,
      grant: raw.grant,
      source: raw.source,
      device: raw.device,
      data: raw.data,
      vault: raw.vault,
      audio: raw.audio,
      book: raw.book,
      media: SealedUpload(raw.media),
      viewer: ScopedViewer(raw.viewer),
      calls: BoundCallPort(raw.calls),
    );
    if (!register(raw, ports) ||
        !raw.source.live(ticket) ||
        !identical(raw.data.editDevice, raw.device)) {
      throw StateError('Native chat unavailable');
    }
    return ports;
  } catch (_) {
    throw StateError('Native chat unavailable');
  }
}

/// For trusted compiled native adapters only. Configuration cannot supply proofs.
/// The native ledger must register the ticket before any acquisition and
/// independently verify the snapshot and receipt under lock. Revalidate both
/// and the exact lease identities at registration and commit. Recovery must
/// remain separately scoped. The authority alone initiates cleanup of all
/// partial and complete attempts and owns the restart transport.
abstract base class NativeEntrySource implements RestartNativeSource {
  NativeChatDevices acquireRaw(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  );

  bool register(NativeChatDevices raw, RestartDevicePorts ports);

  @override
  RestartDevicePorts issue(
    Object ticket,
    CatalogReceipt receipt,
    RestartSnapshot expected,
    void Function(ControlEvent, Object) control,
    void Function() closed,
  ) {
    try {
      final raw = acquireRaw(ticket, receipt, expected, control, closed);
      if (!identical(ticket, raw.ticket) ||
          !identical(raw.source.transport.device, raw.device.entryDevice)) {
        throw StateError('Native chat unavailable');
      }
      return prepareNativeChat(ticket, raw, register);
    } catch (_) {
      throw StateError('Native chat unavailable');
    }
  }
}

/// Platform selection only. The protected native source and R2 authority
/// remain responsible for trust and authorization.
Future<void> startNativeChat(
  RestartNativeSource? source, {
  required Duration limit,
}) {
  RestartNativeSource? accepted;
  try {
    final platform = source?.platform;
    if (platform == 'IP' || platform == 'AN') accepted = source;
  } catch (_) {
    accepted = null;
  }
  return startRestartAuthority(accepted, limit: limit);
}
