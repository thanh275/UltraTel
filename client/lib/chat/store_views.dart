import 'package:flutter/widgets.dart' show Widget;

import '../access/controller.dart' show Stamp;
import '../chat_installation.dart' show EntryStore;
import '../features/feature_scope.dart' show FeatureSources;
import '../features/pane.dart'
    show DirectoryPort, AttachmentPort, LibraryPort, TeamPort, ConferencePort;
import '../inbox/page_request.dart' show InboxProjector, InboxProjectionRef;
import '../runtime.dart' show CopyLease, CopySource;
import '../shell/ports.dart' show RowView, LineView;
import '../sync/cursor.dart' show Document, SearchField, Visibility;
import '../sync/history_request.dart' show HistoryProjector;

/// Independently authenticate exact references, versions and access at use.
/// Synchronous projections must perform no IO.
abstract interface class StoreViewsSource
    implements Visibility, InboxProjector, HistoryProjector, FeatureSources, CopySource {
  RowView? row(String id);
  LineView? line(Document doc);
  Document? document(String room, String id);
  String? preview(String ref);
  Widget? accountQr();
  Stamp? authorizeReference({
    required String purpose,
    required String room,
    required String ref,
  });
}

base mixin StoreViews on EntryStore {
  StoreViewsSource get projections;

  /// Capture the exact authorization and epoch, using the current read
  /// context when stamp is null. A retired guard must never become valid again.
  bool Function()? storeGuard(Stamp? stamp);

  T? _read<T extends Object>(
    Stamp? stamp,
    T? Function(StoreViewsSource) read,
  ) {
    try {
      final valid = storeGuard(stamp);
      if (valid == null || !valid()) return null;
      final source = projections;
      if (!valid()) return null;
      final value = read(source);
      return valid() ? value : null;
    } catch (_) {
      return null;
    }
  }

  @override
  int get generation => _read(null, (source) => source.generation) ?? 0;

  @override
  DateTime? trustedNow() => _read(null, (source) => source.trustedNow());

  @override
  bool visible(Document doc) =>
      _read(null, (source) => source.visible(doc)) ?? false;

  @override
  bool fieldAllowed(Document doc, SearchField field) =>
      _read(null, (source) => source.fieldAllowed(doc, field)) ?? false;

  @override
  Future<bool> fetchOnTap(Document doc) async {
    try {
      final valid = storeGuard(null);
      if (valid == null || !valid()) return false;
      final source = projections;
      if (!valid()) return false;
      final fetched = await source.fetchOnTap(doc);
      return valid() && fetched;
    } catch (_) {
      return false;
    }
  }

  @override
  Object? resolveInbox(
    Stamp stamp,
    List<InboxProjectionRef> refs,
    String? cursor,
  ) => _read(stamp, (source) => source.resolveInbox(stamp, refs, cursor));

  @override
  bool authorizePreview(
    Stamp stamp,
    String room,
    List<InboxProjectionRef> refs,
  ) => _read(stamp, (source) => source.authorizePreview(stamp, room, refs)) ??
      false;

  @override
  Document? resolveHistory(
    Stamp stamp,
    String? room,
    bool search,
    String ref,
    int revision,
    String kind,
    String projection,
  ) => _read(
    stamp,
    (source) => source.resolveHistory(
      stamp, room, search, ref, revision, kind, projection,
    ),
  );

  @override
  DirectoryPort? get directoryPort =>
      _read(null, (source) => source.directoryPort);

  @override
  AttachmentPort? get attachmentPort =>
      _read(null, (source) => source.attachmentPort);

  @override
  LibraryPort? get libraryPort => _read(null, (source) => source.libraryPort);

  @override
  TeamPort? get teamPort => _read(null, (source) => source.teamPort);

  @override
  ConferencePort? get conferencePort =>
      _read(null, (source) => source.conferencePort);

  @override
  RowView? row(String id) => _read(null, (source) => source.row(id));

  @override
  LineView? line(Document doc) => _read(null, (source) => source.line(doc));

  @override
  Document? document(String room, String id) =>
      _read(null, (source) => source.document(room, id));

  @override
  String? preview(String ref) => _read(null, (source) => source.preview(ref));

  @override
  Widget? accountQr() => _read(null, (source) => source.accountQr());

  @override
  Stamp? authorizeReference({
    required String purpose,
    required String room,
    required String ref,
  }) => _read(null, (source) {
    final stamp = source.authorizeReference(
      purpose: purpose, room: room, ref: ref,
    );
    if (stamp == null) return null;
    final current = storeGuard(stamp);
    return current != null && current() ? stamp : null;
  });

  @override
  Future<CopyLease?> prepareCopy(
    Stamp stamp,
    String source,
    String id,
    String kind,
    int revision,
    String dest,
    bool showAuthor,
    String operation,
  ) async {
    CopyLease? issued;
    var released = false;
    void release() {
      if (released) return;
      released = true;
      try {
        issued?.release();
      } catch (_) {}
    }

    try {
      final valid = storeGuard(stamp);
      if (valid == null || !valid()) return null;
      final views = projections;
      if (!valid()) return null;
      final lease = await views.prepareCopy(
        stamp, source, id, kind, revision, dest, showAuthor, operation,
      );
      issued = lease;
      if (!valid() || lease == null ||
          !identical(lease.stamp, stamp) ||
          lease.source != source || lease.id != id || lease.kind != kind ||
          lease.revision != revision || lease.dest != dest ||
          lease.showAuthor != showAuthor || lease.operation != operation ||
          lease.ref.trim().isEmpty) {
        release();
        return null;
      }

      bool current() {
        try {
          if (!released && valid() && !released && lease.current() &&
              valid() && !released) return true;
        } catch (_) {}
        release();
        return false;
      }

      if (!current()) return null;
      return (
        stamp: stamp,
        source: source,
        id: id,
        kind: kind,
        revision: revision,
        dest: dest,
        showAuthor: showAuthor,
        operation: operation,
        ref: lease.ref,
        current: current,
        release: release,
      );
    } catch (_) {
      release();
      return null;
    }
  }
}
