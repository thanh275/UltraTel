part of 'pane.dart';

/// Optional UI projections on the authenticated ChatTransport. Implement only
/// capabilities that can enforce the current account, rights and version.
/// Results must be immutable, scoped to the supplied session/epoch, and wiped
/// on cancelAll. Never derive rights, revision or a plaintext fallback in UI.
enum FeatureIssue {
  offline,
  permission,
  unavailable,
  expired,
  denied,
  full,
  quota,
  answered,
  unsupported,
  unconfirmed,
}

typedef PersonView = ({
  String id,
  String name,
  String? alias,
  String? device,
  bool deviceAllowed,
  String? room,
  bool canChat,
  bool canCall,
  String by,
  String selector,
  int revision,
});
typedef BookView = ({
  List<PersonView> contacts,
  bool enabled,
  int revision,
  bool restarted,
});
typedef PrivacyView = ({
  String field,
  String audience,
  Set<String> allow,
  Set<String> deny,
  int revision,
});

abstract interface class DirectoryPort {
  Future<BookView?> directory(ChatSession session);
  Future<String?> scanContact(ChatSession session);
  Future<String?> sealAlias(ChatSession session, String peer, String alias);
  Future<PrivacyView?> blockingPolicy(ChatSession session, String peer);
}

typedef LocalAsset = ({
  String handle,
  String kind,
  String label,
  int height,
  int bytes,
});
typedef Destination = ({
  String id,
  String title,
  int version,
  Set<String> kinds,
});
typedef LibraryItem = ({
  String reference,
  String message,
  String title,
  String subtitle,
  String kind,
  int epoch,
  int version,
  Set<ItemAction> actions,
  bool removeForAll,
  String? album,
});
typedef LibraryPage = ({List<LibraryItem> items, String? next});

abstract interface class AttachmentPort {
  /// Picks opaque in-memory handles (including a pending authorized drop/paste).
  Future<List<LocalAsset>> pick(
    ChatSession session,
    String room,
    String source,
  );
  Future<LocalAsset?> describe(ChatSession session, String capture);
  Future<Destination?> destination(ChatSession session, String room);

  /// Return a protected edit handle, not caption, drawing or photo bytes.
  Future<String?> edit(
    ChatSession session,
    LocalAsset file,
    Tool tool,
    List<Edit> previous,
  );
  Widget? preview(ChatSession session, LocalAsset file, List<Edit> edits);
}

/// One panel operation owns this cancellation signal. It can only withdraw a
/// request. Session and object authority still come from the protected ports.
final class LibraryRequest {
  LibraryRequest._();

  final _cut = Completer<void>();
  final _listeners = <void Function()>{};

  bool get active => !_cut.isCompleted;

  void Function() onCancel(void Function() stop) {
    if (!active) {
      stop();
      return () {};
    }
    _listeners.add(stop);
    return () => _listeners.remove(stop);
  }

  void _cancel() {
    if (!active) return;
    _cut.complete();
    final listeners = _listeners.toList(growable: false);
    _listeners.clear();
    var failed = false;
    for (final stop in listeners) {
      try {
        stop();
      } catch (_) {
        failed = true;
      }
    }
    if (failed) throw FeatureIssue.denied;
  }

  Future<void> _wait(Future<void> pending) =>
      Future.any<void>([pending, _cut.future]);
}

abstract interface class LibraryPort {
  /// Resolve the protected listMedia page only; no download until viewer.open.
  Future<LibraryPage?> project(
    ChatSession session,
    String room,
    String category,
    Object page,
    LibraryRequest request,
  );
  Widget? render(ChatSession session, FileView view);
  Duration? duration(ChatSession session, FileView view);
  Future<List<Destination>> targets(
    ChatSession session,
    LibraryItem source,
    LibraryRequest request,
  );
  Future<Prepared?> rebind(
    ChatSession session,
    LibraryItem source,
    Destination target,
    String operation,
    LibraryRequest request,
  );
  Future<bool> locate(
    String room,
    String message,
    int epoch,
    LibraryRequest request,
  );
}

typedef MemberView = ({String id, String name, String role, bool muted});
typedef TeamView = ({
  String id,
  String name,
  String description,
  String self,
  String role,
  int version,
  bool canInvite,
  bool canCall,
  bool approval,
  bool history,
  Map<String, bool> switches,
  List<MemberView> members,
  List<MemberView> pending,
  List<MemberView> banned,
  List<({String kind, String sender})> events,
});
typedef Invitation = ({String group, String token, String channel});

abstract interface class TeamPort {
  Future<TeamView?> team(ChatSession session, String group);
  Future<String?> sealProfile(
    ChatSession session,
    String? group,
    String action,
    String text,
  );
  Future<String?> avatar(ChatSession session, String group);
  Future<Invitation?> invitation(
    ChatSession session, {
    required bool scan,
    String? link,
  });
  Future<String?> previewName(ChatSession session, Preview preview);
  Future<bool> shareInvite(
    ChatSession session,
    String group,
    int version, {
    required bool qr,
  });
  Future<List<MemberView>> candidates(ChatSession session, String group);
}

typedef CallView = ({
  String self,
  String? starter,
  String? speaker,
  Map<String, String> names,
  bool mic,
  bool camera,
  Map<String, String> deviceNames,
});

abstract interface class ConferencePort {
  /// Never infer who is speaking, who started, or who owns a leg from ordering.
  CallView? state(ChatSession session, CallState call);
  Widget? videoSurface(ChatSession session, CallState call, String id);
  Future<List<TeamView>> sharedGroups(ChatSession session, CallState direct);
}
