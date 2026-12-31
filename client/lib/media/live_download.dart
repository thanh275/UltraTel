import 'dart:async';

import 'package:flutter/widgets.dart' show Widget;

import '../chat/session.dart' show ChatSession;
import '../features/pane.dart'
    show Destination, LibraryItem, LibraryPage, LibraryPort, LibraryRequest;
import 'controller.dart';
import 'viewer.dart';
import 'live_objects.dart';
import 'live_viewer.dart';
import 'live_upload.dart';

/// Resolve only the authenticated listMedia handle and signed continuation.
/// No payload fetch takes place during projection. Rebind checks the current
/// original ACL, epoch, destination version and rights before minting the
/// private envelope. Server publication stays in MediaController.reuse.
typedef LibraryPrimitives = ({
  Future<List<LibraryItem>> Function(
    Object,
    MediaRead,
    String,
    String,
    String,
    String?,
  )
  page,
  bool Function(Object, MediaOwner, LibraryItem, ItemAction) authorize,
  Future<List<Destination>> Function(Object, MediaRead, LibraryItem) targets,
  Future<Prepared> Function(Object, MediaWork, LibraryItem, Destination, String)
  rebind,
  Future<bool> Function(Object, MediaRead, String, String) locate,
});

final class LiveLibrary implements LibraryPort {
  LiveLibrary(this._objects, this._viewer, this._upload, this._native);
  final LiveObjects _objects;
  final LiveViewer _viewer;
  final LiveUpload _upload;
  final LibraryPrimitives _native;
  Object get _ticket => _objects.ticket;

  bool _calling = false;
  T _invoke<T>(T Function() call) {
    if (_calling || _objects.dispatchBlocked) _objects.deny();
    _calling = true;
    try {
      return call();
    } finally {
      _calling = false;
    }
  }

  // Read-only library requests borrow no asset. Register cancellation
  // separately so the original read can cover teardown callbacks too.
  Future<T> _read<T>(
    ChatSession? session,
    LibraryRequest request,
    T denied,
    Future<T> Function(MediaRead) start,
  ) async {
    if (!request.active) return denied;
    final read = _objects.read(session);
    if (!request.active) return denied;
    final subscription = _objects.begin(read.owner.session);
    final cut = Completer<void>();
    late T result;
    void Function()? detach;
    try {
      if (!request.active) return denied;
      _objects.bindClaim(
        subscription,
        detached: (_) {
          if (!cut.isCompleted) cut.complete();
        },
      );
      detach = request.onCancel(() {
        if (!cut.isCompleted) cut.complete();
        _objects.abort(subscription);
      });
      // Give providers only a request-scoped read. It expires on abort,
      // including successful return. Keep the cleanup witness private.
      if (!request.active ||
          !read.current() ||
          !subscription.current() ||
          !request.active)
        return denied;
      result = await Future.any<T>([
        start(subscription.read),
        cut.future.then((_) => denied),
      ]);
      if (!subscription.current() || !request.active) return denied;
    } finally {
      detach?.call();
      _objects.abort(subscription);
    }
    return read.current() && request.active ? result : denied;
  }

  // Observe loss even when a provider revokes inside dispatch and
  // leaves the returned future unresolved.
  Future<T> _send<T>(Future<T> Function() start, bool Function() current) {
    final pending = _invoke(start);
    var kept = false;
    try {
      if (!current()) _objects.deny();
      kept = true;
      return pending;
    } finally {
      if (!kept) pending.ignore();
    }
  }

  LibraryItem? _copy(LibraryItem row) {
    final actions = Set<ItemAction>.unmodifiable(row.actions);
    if (!mediaId(row.reference) ||
        !mediaId(row.message) ||
        row.epoch < 1 ||
        row.epoch > 9007199254740991 ||
        row.version < 1 ||
        row.version > 9007199254740991 ||
        row.removeForAll && !actions.contains(ItemAction.remove) ||
        row.album != null && !mediaId(row.album!) ||
        !mediaKinds.contains(row.kind) && row.kind != 'link')
      return null;
    return (
      reference: row.reference,
      message: row.message,
      title: row.title,
      subtitle: row.subtitle,
      kind: row.kind,
      epoch: row.epoch,
      version: row.version,
      actions: actions,
      removeForAll: row.removeForAll,
      album: row.album,
    );
  }

  @override
  Future<LibraryPage?> project(
    ChatSession session,
    String room,
    String category,
    Object page,
    LibraryRequest request,
  ) async {
    if (_calling ||
        !mediaId(room) ||
        !const {'visual', 'voice', 'file', 'link'}.contains(category) ||
        page is! Map<String, Object>)
      return null;
    return _read<LibraryPage?>(session, request, null, (read) async {
      final fields = _objects.snapshot(
        () => Map<String, Object>.unmodifiable(page),
      );
      final key = fields['page'], next = fields['next'];
      if (!fields.keys.every(const {'page', 'next'}.contains) ||
          key is! String ||
          !mediaId(key) ||
          next != null && (next is! String || !mediaId(next)) ||
          !read.current())
        return null;
      final rows = await _send(
        () => _native.page(_ticket, read, room, category, key, next as String?),
        read.current,
      );
      if (!read.current()) return null;
      final items = _objects.snapshot<List<LibraryItem>?>(() {
        final messages = <String>{};
        final result = <LibraryItem>[];
        final count = rows.length;
        if (count < 0) return null;
        for (var i = 0; i < count; i++) {
          final row = _copy(rows[i]);
          if (row == null ||
              !messages.add(row.message) ||
              (category == 'visual'
                  ? !const {'image', 'video'}.contains(row.kind)
                  : row.kind != category))
            return null;
          result.add(row);
        }
        return rows.length == count
            ? List<LibraryItem>.unmodifiable(result)
            : null;
      });
      return items != null && read.current()
          ? (items: items, next: next as String?)
          : null;
    });
  }

  // The viewer owns the prior grant, so it must also handle failure
  // *before* a fresh observation is available. Never prefetch a read here.
  T? _present<T>(T? Function() draw) {
    if (_calling) return null;
    _calling = true;
    try {
      return draw();
    } finally {
      _calling = false;
    }
  }

  @override
  Widget? render(ChatSession session, FileView view) =>
      _present(() => _viewer.render(session, view));
  @override
  Duration? duration(ChatSession session, FileView view) =>
      _present(() => _viewer.duration(session, view));

  bool _canForward(MediaRead read, LibraryItem source) =>
      !_calling &&
      source.actions.contains(ItemAction.forward) &&
      read.current() &&
      _invoke(
        () =>
            _native.authorize(_ticket, read.owner, source, ItemAction.forward),
      ) &&
      read.current();

  Future<List<Destination>> _destinations(
    MediaRead read,
    LibraryItem source,
  ) async {
    if (!_canForward(read, source)) return const [];
    final rows = await _send(
      () => _native.targets(_ticket, read, source),
      () => _canForward(read, source),
    );
    if (!_canForward(read, source)) return const [];
    final result = _objects.snapshot(() {
      final ids = <String>{}, allowed = <Destination>[];
      final count = rows.length;
      for (var i = 0; i < count; i++) {
        final target = freezeTarget(rows[i]);
        if (!ids.add(target.id)) return const <Destination>[];
        if (target.kinds.contains(source.kind)) allowed.add(target);
      }
      return count == rows.length
          ? List<Destination>.unmodifiable(allowed)
          : const <Destination>[];
    });
    return _canForward(read, source) ? result : const [];
  }

  @override
  Future<List<Destination>> targets(
    ChatSession session,
    LibraryItem source,
    LibraryRequest request,
  ) async {
    if (_calling) return const [];
    return _read<List<Destination>>(session, request, const [], (read) async {
      final item = _objects.snapshot(() => _copy(source));
      if (item == null) return const [];
      return _destinations(read, item);
    });
  }

  @override
  Future<Prepared?> rebind(
    ChatSession session,
    LibraryItem source,
    Destination target,
    String operation,
    LibraryRequest request,
  ) async {
    if (_calling || !request.active || !mediaId(operation)) return null;
    final held = _upload.bindTurn();
    final work = _objects.begin(session);
    var kept = false;
    void Function()? detach;
    try {
      // Remain subscribed up to and through the wrapper handoff. The UI
      // has its own finally on success, and may close at any earlier await.
      detach = request.onCancel(() => _objects.abort(work));
      if (!request.active || !work.current() || !request.active) return null;
      final item = _objects.snapshot(() => _copy(source));
      final to = _objects.snapshot(() => freezeTarget(target));
      if (item == null ||
          !request.active ||
          !to.kinds.contains(item.kind) ||
          !held() ||
          !work.current() ||
          !held())
        return null;
      bool valid() =>
          request.active &&
          held() &&
          work.current() &&
          _canForward(work.read, item) &&
          work.current() &&
          held() &&
          request.active;
      if (!valid()) return null;
      final prepared = await _upload.forward(
        work,
        to,
        operation,
        item.reference,
        () async {
          if (!valid()) return null;
          final allowed = await _destinations(work.read, item);
          if (!valid() ||
              !allowed.any(
                (v) =>
                    v.id == to.id &&
                    v.version == to.version &&
                    v.title == to.title &&
                    v.kinds.length == to.kinds.length &&
                    v.kinds.containsAll(to.kinds),
              ) ||
              !_objects.targetCurrent(work.read.owner, to) ||
              !valid())
            return null;
          final value = await _send(
            () => _native.rebind(_ticket, work, item, to, operation),
            () =>
                valid() &&
                _objects.targetCurrent(work.read.owner, to) &&
                valid(),
          );
          return valid() &&
                  _objects.targetCurrent(work.read.owner, to) &&
                  valid()
              ? value
              : null;
        },
      );
      if (prepared == null ||
          !valid() ||
          !_upload.current(
            prepared,
            to.id,
            operation,
            source: item.reference,
          ) ||
          !request.active)
        return null;
      kept = true;
      return prepared;
    } finally {
      if (!kept) {
        detach?.call();
        _objects.abort(work);
      }
    }
  }

  @override
  Future<bool> locate(
    String room,
    String message,
    int epoch,
    LibraryRequest request,
  ) async {
    if (_calling || !mediaId(room) || !mediaId(message)) return false;
    return _read<bool>(
      null,
      request,
      false,
      (read) async =>
          epoch == read.owner.epoch &&
          read.current() &&
          await _send(
            () => _native.locate(_ticket, read, room, message),
            read.current,
          ) &&
          read.current(),
    );
  }
}
