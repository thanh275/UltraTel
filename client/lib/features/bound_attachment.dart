import 'package:flutter/widgets.dart' show Widget;

import '../chat/session.dart' show ChatSession;
import '../media/controller.dart' show Tool, Edit;
import 'feature_scope.dart' show FeatureAccess;
import 'pane.dart' show AttachmentPort, LocalAsset, Destination;

AttachmentPort bindAttachment(FeatureAccess access, AttachmentPort source) =>
    _BoundAttachment(access, source);

final class _BoundAttachment implements AttachmentPort {
  final FeatureAccess _access;
  final AttachmentPort _source;

  _BoundAttachment(this._access, this._source);

  @override
  Future<List<LocalAsset>> pick(
    ChatSession session,
    String room,
    String source,
  ) => _access.run<List<LocalAsset>>(session, () async {
    return List<LocalAsset>.unmodifiable(
      await _source.pick(session, room, source),
    );
  });

  @override
  Future<LocalAsset?> describe(ChatSession session, String capture) =>
      _access.run<LocalAsset?>(session, () async {
        return await _source.describe(session, capture);
      });

  @override
  Future<Destination?> destination(ChatSession session, String room) =>
      _access.run<Destination?>(session, () async {
        final value = await _source.destination(session, room);
        if (value == null) return null;
        return (
          id: value.id,
          title: value.title,
          version: value.version,
          kinds: Set<String>.unmodifiable(value.kinds),
        );
      });

  @override
  Future<String?> edit(
    ChatSession session,
    LocalAsset file,
    Tool tool,
    List<Edit> previous,
  ) => _access.run<String?>(session, () async {
    return await _source.edit(
      session,
      file,
      tool,
      List<Edit>.unmodifiable(previous),
    );
  });

  @override
  Widget? preview(ChatSession session, LocalAsset file, List<Edit> edits) =>
      _access.project<Widget>(session, () {
        // The native source must revoke the preview on cancellation.
        return _source.preview(session, file, List<Edit>.unmodifiable(edits));
      });
}
