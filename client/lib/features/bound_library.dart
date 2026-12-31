import 'package:flutter/widgets.dart' show Widget;

import '../chat/session.dart' show ChatSession;
import '../media/controller.dart' show Prepared;
import '../media/viewer.dart' show FileView, ItemAction;
import 'feature_scope.dart' show FeatureAccess;
import 'pane.dart'
    show
        Destination,
        FeatureIssue,
        LibraryItem,
        LibraryPage,
        LibraryPort,
        LibraryRequest;

LibraryPort bindLibrary(FeatureAccess access, LibraryPort source) =>
    _BoundLibrary(access, source);

final class _BoundLibrary implements LibraryPort {
  final FeatureAccess _access;
  final LibraryPort _source;

  _BoundLibrary(this._access, this._source);

  Future<T> _run<T>(
    ChatSession session,
    LibraryRequest request,
    Future<T> Function() work,
  ) async {
    if (!request.active) throw FeatureIssue.denied;
    final result = await _access.run<T>(session, () async {
      if (!request.active) throw FeatureIssue.denied;
      final value = await work();
      if (!request.active) throw FeatureIssue.denied;
      return value;
    });
    if (!request.active) throw FeatureIssue.denied;
    return result;
  }

  @override
  Future<LibraryPage?> project(
    ChatSession session,
    String room,
    String category,
    Object page,
    LibraryRequest request,
  ) => _run<LibraryPage?>(session, request, () async {
    final result = await _source.project(
      session,
      room,
      category,
      page,
      request,
    );
    if (result == null) return null;
    return (
      items: List<LibraryItem>.unmodifiable(
        result.items.map(
          (item) => (
            reference: item.reference,
            message: item.message,
            title: item.title,
            subtitle: item.subtitle,
            kind: item.kind,
            epoch: item.epoch,
            version: item.version,
            actions: Set<ItemAction>.unmodifiable(item.actions),
            removeForAll: item.removeForAll,
            album: item.album,
          ),
        ),
      ),
      next: result.next,
    );
  });

  @override
  Widget? render(ChatSession session, FileView view) =>
      _access.project<Widget>(session, () {
        return _source.render(session, view);
      });

  @override
  Duration? duration(ChatSession session, FileView view) =>
      _access.project<Duration>(session, () {
        return _source.duration(session, view);
      });

  @override
  Future<List<Destination>> targets(
    ChatSession session,
    LibraryItem source,
    LibraryRequest request,
  ) => _run<List<Destination>>(session, request, () async {
    final result = await _source.targets(session, source, request);
    return List<Destination>.unmodifiable(
      result.map(
        (target) => (
          id: target.id,
          title: target.title,
          version: target.version,
          kinds: Set<String>.unmodifiable(target.kinds),
        ),
      ),
    );
  });

  /// The protected source must wipe unclaimed envelopes on cancellation,
  /// including late completions. The UI releases successfully delivered envelopes.
  @override
  Future<Prepared?> rebind(
    ChatSession session,
    LibraryItem source,
    Destination target,
    String operation,
    LibraryRequest request,
  ) => _run<Prepared?>(
    session,
    request,
    () => _source.rebind(session, source, target, operation, request),
  );

  @override
  Future<bool> locate(
    String room,
    String message,
    int epoch,
    LibraryRequest request,
  ) {
    final session = _access.session;
    return _run<bool>(session, request, () async {
      if (session.epoch != epoch) throw FeatureIssue.denied;
      final found = await _source.locate(room, message, epoch, request);
      if (session.epoch != epoch) throw FeatureIssue.denied;
      return found;
    });
  }
}
