import '../chat/session.dart' show ChatSession;
import '../groups/controller.dart' show Preview;
import 'feature_scope.dart' show FeatureAccess;
import 'pane.dart' show Invitation, MemberView, TeamPort, TeamView;

TeamPort bindTeam(FeatureAccess access, TeamPort source) =>
    _BoundTeam(access, source);

final class _BoundTeam implements TeamPort {
  final FeatureAccess _access;
  final TeamPort _source;

  _BoundTeam(this._access, this._source);

  @override
  Future<TeamView?> team(ChatSession session, String group) =>
      _access.run<TeamView?>(session, () async {
        if (group.isEmpty || group.trim() != group) return null;
        // Native must provide only authorized, authenticated Group.ProjectEvent
        // projections from the current group version after the final membership
        // check, never raw event data.
        final view = await _source.team(session, group);
        if (view == null ||
            view.id != group ||
            view.self.isEmpty ||
            view.version <= 0 ||
            view.version > 9007199254740991) {
          return null;
        }
        final members = List<MemberView>.unmodifiable(view.members);
        final events = List<({String kind, String sender})>.unmodifiable(
          view.events,
        );
        final self = members.where((m) => m.id == view.self);
        if (self.length != 1 || self.single.role != view.role) return null;
        const kinds = {
          'group.created',
          'group.joined',
          'group.left',
          'group.deleted',
          'group.transferred',
          'group.promoted',
          'group.avatar',
          'group.pin',
          'group.timer',
        };
        if (events.any((event) => !kinds.contains(event.kind))) return null;
        return (
          id: view.id,
          name: view.name,
          description: view.description,
          self: view.self,
          role: view.role,
          version: view.version,
          canInvite: view.canInvite,
          canCall: view.canCall,
          approval: view.approval,
          history: view.history,
          switches: Map<String, bool>.unmodifiable(view.switches),
          members: members,
          pending: List<MemberView>.unmodifiable(view.pending),
          banned: List<MemberView>.unmodifiable(view.banned),
          events: events,
        );
      });

  @override
  Future<String?> sealProfile(
    ChatSession session,
    String? group,
    String action,
    String text,
  ) => _access.run<String?>(session, () async {
    return await _source.sealProfile(session, group, action, text);
  });

  @override
  Future<String?> avatar(ChatSession session, String group) =>
      _access.run<String?>(session, () async {
        return await _source.avatar(session, group);
      });

  @override
  Future<Invitation?> invitation(
    ChatSession session, {
    required bool scan,
    String? link,
  }) => _access.run<Invitation?>(session, () async {
    return await _source.invitation(session, scan: scan, link: link);
  });

  @override
  Future<String?> previewName(ChatSession session, Preview preview) =>
      _access.run<String?>(session, () async {
        return await _source.previewName(session, preview);
      });

  @override
  Future<bool> shareInvite(
    ChatSession session,
    String group,
    int version, {
    required bool qr,
  }) => _access.run<bool>(session, () async {
    return await _source.shareInvite(session, group, version, qr: qr);
  });

  @override
  Future<List<MemberView>> candidates(ChatSession session, String group) =>
      _access.run<List<MemberView>>(session, () async {
        final members = await _source.candidates(session, group);
        return List<MemberView>.unmodifiable(members);
      });
}
