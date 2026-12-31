import '../chat/session.dart' show ChatSession;
import 'pane.dart'
    show DirectoryPort, AttachmentPort, LibraryPort, TeamPort, ConferencePort;

/// The trusted adapter must verify exact session identity, transport and gate
/// ownership, the captured epoch and cancellation state before and after each
/// callback, including asynchronous completion. Reject stale results.
/// Returned views must be immutable snapshots, including nested collections.
abstract interface class FeatureAccess {
  ChatSession get session;
  Future<T> run<T>(ChatSession owner, Future<T> Function() work);
  T? project<T extends Object>(ChatSession owner, T? Function() read);
}

/// Only the trusted source implements this interface. Its raw underlying ports
/// must never reach the UI. At cancelAll, the native source must revoke handles
/// and wipe scoped data. It must independently enforce ACLs at commit and
/// during view and render operations.
abstract interface class FeatureSources {
  DirectoryPort? get directoryPort;
  AttachmentPort? get attachmentPort;
  LibraryPort? get libraryPort;
  TeamPort? get teamPort;
  ConferencePort? get conferencePort;
}

/// Resolves only wrappers bound to the exact owning session, or null when
/// unavailable or unauthorized. Never expose a raw underlying port to the UI.
abstract interface class FeatureResolver {
  T? featurePort<T extends Object>(ChatSession owner);
}
