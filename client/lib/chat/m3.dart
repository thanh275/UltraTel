import '../access/controller.dart';
import '../contacts/controller.dart';
import '../groups/controller.dart';
import '../media/controller.dart';
import '../media/viewer.dart';
import '../messages/controller.dart' show AudioPort;
import '../restart/controller.dart';
import '../sync/cursor.dart';
import 'coordinator.dart';
import 'session.dart';

// @A4a A4b A4c G1d F1c F1d
// One session owns all surfaces. The shell calls these lifecycle methods, never restores an old inbox itself.
final class M3Client {
  final Coordinator chat;
  final RestartController restart;
  final PeerNotice notices = PeerNotice();
  late final MediaController media;
  late final Viewer viewer;
  late final GroupsController groups;
  M3Client._(this.chat, this.restart, MediaPort encoder, MemoryViewer player) {
    final s = chat.session;
    media = MediaController(s, encoder);
    viewer = Viewer(s, player);
    chat.captureFiles = viewer.captureCheck;
    groups = GroupsController(s, drop);
    s.attach(notices.clear);
  }
  factory M3Client(
    GuardPort base,
    RestartVault vault,
    RestartTransport commands,
    ChatTransport transport,
    Surfaces ui,
    Visibility rights,
    AudioPort audio,
    AddressBook book,
    void Function(String?, bool) warning,
    MediaPort encoder,
    MemoryViewer player,
  ) {
    final gate = RestartController(base, vault, commands);
    return M3Client._(
      Coordinator(gate, transport, ui, rights, audio, book, warning),
      gate,
      encoder,
      player,
    );
  }
  void drop(String room) {
    chat.session.invalidate();
    chat.invalidate();
  }

  Future<void> digit(int number) async {
    try {
      await chat.access.digit(number);
    } finally {
      if (chat.access.gate == Gate.blank || restart.restartPending)
        await reconcile();
    }
  }

  Future<void> foreground({required bool online}) async {
    chat.access.foreground(online: online);
    if (online) await reconcile();
  }

  Future<void> reconcile() async {
    try {
      await chat.access.reconcile();
    } catch (_) {
      return;
    }
    if (!restart.restartPending && chat.session.open) await chat.start();
  }

  // Only events from the verified account cursor are passed here, never raw push content.
  Future<bool> change(Change e) async {
    if (e.kind == 'generation.changed' || e.kind == 'device.revoked') {
      chat.access.interrupt(Signal.revoke);
      return false;
    }
    if (!chat.session.open) return false;
    switch (e.kind) {
      case 'reference.revoked':
      case 'group.changed':
      case 'group.policy':
      case 'group.joined':
      case 'peer.restarted':
      case 'conversation.cleared':
      case 'privacy.changed':
      case 'message.removed':
      case 'message.changed':
      case 'retention.changed':
      case 'policy.changed':
        drop(e.room);
        return chat.start();
      case 'attachment.committed':
      case 'quota.changed':
      case 'quota.reserved':
        return chat.start();
      default:
        return false;
    }
  }

  // @F1d F1b F1c
  Future<bool> removeFromLibrary(
    String room,
    String message,
    bool both,
    int version,
    String operation,
  ) async {
    if (!chat.session.open) return false;
    final ok = await chat.retention.removeMessage(
      room,
      message,
      both,
      version,
      operation,
    );
    if (ok) {
      drop(room);
      await chat.refreshAfterRemoval(true);
    }
    return ok;
  }

  Future<Sent?> reuse(
    String source,
    String target,
    int version,
    String op,
    String kind,
    Prepared rebound, {
    required bool Function() origin,
  }) => media.reuse(source, target, version, op, kind, rebound, origin: origin);

  Future<bool> source(
    String room,
    String id,
    Future<bool> Function(String, String, int) locate,
  ) async {
    if (!chat.session.open || room.isEmpty || id.isEmpty) return false;
    final epoch = chat.session.epoch;
    if (!await chat.openRoom(room) ||
        epoch != chat.session.epoch ||
        !chat.session.open)
      return false;
    final found = await locate(room, id, epoch);
    return found && chat.session.open && epoch == chat.session.epoch;
  }

  void dispose() {
    chat.access.interrupt(Signal.background);
    chat.session.detach(notices.clear);
    groups.dispose();
    media.dispose();
    viewer.dispose();
    notices.clear();
  }
}
