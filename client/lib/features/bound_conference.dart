import 'package:flutter/widgets.dart' show Widget;

import '../calls/controller.dart' show CallState;
import '../chat/session.dart' show ChatSession;
import 'feature_scope.dart' show FeatureAccess;
import 'pane.dart' show CallView, ConferencePort, MemberView, TeamView;

ConferencePort bindConference(FeatureAccess access, ConferencePort source) =>
    _BoundConference(access, source);

final class _BoundConference implements ConferencePort {
  final FeatureAccess _access;
  final ConferencePort _source;

  _BoundConference(this._access, this._source);

  @override
  CallView? state(ChatSession session, CallState call) =>
      _access.project<CallView>(session, () {
        final view = _source.state(session, call);
        if (view == null) return null;
        return (
          self: view.self,
          starter: view.starter,
          speaker: view.speaker,
          names: Map<String, String>.unmodifiable(view.names),
          mic: view.mic,
          camera: view.camera,
          deviceNames: Map<String, String>.unmodifiable(view.deviceNames),
        );
      });

  @override
  Widget? videoSurface(ChatSession session, CallState call, String id) =>
      _access.project<Widget>(session, () {
        return _source.videoSurface(session, call, id);
      });

  @override
  Future<List<TeamView>> sharedGroups(ChatSession session, CallState direct) =>
      _access.run<List<TeamView>>(session, () async {
        final groups = await _source.sharedGroups(session, direct);
        return List<TeamView>.unmodifiable(
          groups.map((group) => (
            id: group.id,
            name: group.name,
            description: group.description,
            self: group.self,
            role: group.role,
            version: group.version,
            canInvite: group.canInvite,
            canCall: group.canCall,
            approval: group.approval,
            history: group.history,
            switches: Map<String, bool>.unmodifiable(group.switches),
            members: List<MemberView>.unmodifiable(group.members),
            pending: List<MemberView>.unmodifiable(group.pending),
            banned: List<MemberView>.unmodifiable(group.banned),
            events: List<({String kind, String sender})>.unmodifiable(
              group.events,
            ),
          )),
        );
      });
}
