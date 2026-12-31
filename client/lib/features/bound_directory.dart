import '../chat/session.dart' show ChatSession;
import 'feature_scope.dart' show FeatureAccess;
import 'pane.dart' show DirectoryPort, BookView, PersonView, PrivacyView;

DirectoryPort bindDirectory(FeatureAccess access, DirectoryPort source) =>
    _BoundDirectory(access, source);

final class _BoundDirectory implements DirectoryPort {
  final FeatureAccess _access;
  final DirectoryPort _source;

  _BoundDirectory(this._access, this._source);

  @override
  Future<BookView?> directory(ChatSession session) =>
      _access.run<BookView?>(session, () async {
        final view = await _source.directory(session);
        if (view == null) return null;
        return (
          contacts: List<PersonView>.unmodifiable(view.contacts),
          enabled: view.enabled,
          revision: view.revision,
          restarted: view.restarted,
        );
      });

  @override
  Future<String?> scanContact(ChatSession session) =>
      _access.run<String?>(session, () async {
        return await _source.scanContact(session);
      });

  @override
  Future<String?> sealAlias(ChatSession session, String peer, String alias) =>
      _access.run<String?>(session, () async {
        return await _source.sealAlias(session, peer, alias);
      });

  @override
  Future<PrivacyView?> blockingPolicy(ChatSession session, String peer) =>
      _access.run<PrivacyView?>(session, () async {
        final view = await _source.blockingPolicy(session, peer);
        if (view == null) return null;
        return (
          field: view.field,
          audience: view.audience,
          allow: Set<String>.unmodifiable(view.allow),
          deny: Set<String>.unmodifiable(view.deny),
          revision: view.revision,
        );
      });
}
