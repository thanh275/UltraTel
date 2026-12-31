part of 'pane.dart';

class _Library extends _Panel {
  String _category = 'visual';
  late final _filter = field();
  String? _cursor;
  final List<LibraryItem> _items = [];
  LibraryItem? _selected;
  FileView? _view;
  Object? _opening;
  LibraryRequest? _pending;

  void _cancelRequest() {
    final request = _pending;
    _pending = null;
    request?._cancel();
  }

  Future<void> _request(Future<void> Function(LibraryRequest) work) async {
    if (_pending != null || !live || _pending != null)
      throw FeatureIssue.denied;
    final request = LibraryRequest._();
    _pending = request;
    try {
      await request._wait(work(request));
    } finally {
      if (identical(_pending, request)) _pending = null;
      request._cancel();
    }
  }

  void _lost(Object turn) {
    if (!identical(_opening, turn)) return;
    _opening = null;
    _view = null;
    _full = false;
    _seek = 0;
    _targets = null;
    _selected = null;
    try {
      // Revoke before a late directory or forwarding result can re-enter.
      // The view is already gone. Do not close a successor's handle.
      _cancelRequest();
    } finally {
      scheduleMicrotask(() {
        if (live && _opening == null) setState(() {});
      });
    }
  }

  bool _visible(FileView file) =>
      live &&
      identical(_view, file) &&
      viewer.permits(file) &&
      identical(_view, file);
  List<Destination>? _targets;
  double _seek = 0, _scale = 1;
  bool _full = false;
  LibraryPort? get bridge => port<LibraryPort>();
  Viewer get viewer => client.base.viewer;
  void _close() {
    final owned = _opening;
    _opening = null;
    _selected = null;
    _targets = null;
    _view = null;
    _full = false;
    _seek = 0;
    try {
      _cancelRequest();
    } finally {
      if (owned != null) viewer.closeFor(owned);
    }
  }

  @override
  void release() {
    _items.clear();
    _cursor = null;
    _close();
  }

  @override
  bool get nested => _selected != null;
  @override
  bool popLocal() {
    if (_selected == null) return false;
    change(_close);
    return true;
  }

  @override
  Future<void> load() => _fetch();
  Future<void> _fetch({bool more = false}) async {
    if (!more) release();
    await _request((request) => _page(request, more));
  }

  Future<void> _page(LibraryRequest request, bool more) async {
    final cursor = _cursor, target = room, category = _category;
    final media = client.base.media, owner = session;
    final turn = media.bindTurn();
    bool current() =>
        request.active &&
        live &&
        turn() &&
        identical(owner, session) &&
        identical(media, client.base.media) &&
        target == room &&
        category == _category &&
        cursor == _cursor &&
        request.active;
    if (target.isEmpty || more && cursor == null || !current())
      throw FeatureIssue.denied;
    final response = await media.library(target, category, cursor: cursor);
    if (!current()) throw FeatureIssue.denied;
    final raw = require(response);
    final adapter = bridge;
    if (!current()) throw FeatureIssue.denied;
    if (adapter == null && raw is! LibraryPage) throw FeatureIssue.unavailable;
    final page = raw is LibraryPage
        ? raw
        : require(
            await adapter!.project(owner, target, category, raw, request),
          );
    if (!current() ||
        page.next != null && (page.next == cursor || page.next!.isEmpty)) {
      throw FeatureIssue.denied;
    }
    final seen = _items.map((item) => item.message).toSet();
    final items = List<LibraryItem>.unmodifiable(page.items);
    if (items.any(
          (i) => i.version < 1 || i.message.isEmpty || !seen.add(i.message),
        ) ||
        !current())
      throw FeatureIssue.denied;
    _items.addAll(items);
    _cursor = page.next;
  }

  LibraryItem _permitted(ItemAction a) {
    final i = require(_selected);
    if (!i.actions.contains(a) || !_items.contains(i))
      throw FeatureIssue.denied;
    return i;
  }

  Future<void> _open({LibraryItem? next}) async {
    final i = next ?? _permitted(ItemAction.open);
    if (!_items.contains(i) ||
        !i.actions.contains(ItemAction.open) ||
        i.epoch <= 0 ||
        i.reference.isEmpty)
      throw FeatureIssue.denied;
    _cancelRequest();
    _view = null;
    _targets = null;
    _seek = 0;
    _full = false;
    final turn = Object();
    _opening = turn;
    void lost() => _lost(turn);
    var installed = false;
    try {
      final view = require(
        next == null
            ? await viewer.open(
                room,
                i.reference,
                i.epoch,
                tapped: true,
                opener: turn,
                onClose: lost,
              )
            : await viewer.next(
                room,
                i.reference,
                i.epoch,
                opener: turn,
                onClose: lost,
              ),
      );
      if (!identical(_opening, turn) ||
          !_items.contains(i) ||
          !i.actions.contains(ItemAction.open) ||
          !viewer.permits(view) ||
          !identical(_opening, turn))
        throw FeatureIssue.denied;
      _view = view;
      _selected = i;
      installed = true;
    } finally {
      if (!installed && identical(_opening, turn)) {
        _opening = null;
        viewer.closeFor(turn);
      }
    }
  }

  Future<void> _child(FileView parent, Child c) async {
    final item = _permitted(ItemAction.open);
    if (!_visible(parent)) throw FeatureIssue.denied;
    final view = await viewer.child(c.id);
    if (!live || !identical(_view, parent) || _selected != item) return;
    if (view == null) throw FeatureIssue.unsupported;
    if (!viewer.permits(view) || !identical(_view, parent))
      throw FeatureIssue.denied;
    _view = view;
    _seek = 0;
  }

  Future<void> _source() async {
    final i = _permitted(ItemAction.source), p = require(bridge);
    _close();
    await _request((request) async {
      final ok = await client.base.source(room, i.message, (target, id, epoch) {
        if (!request.active) throw FeatureIssue.denied;
        return p.locate(target, id, epoch, request);
      });
      if (!request.active) return;
      check(ok);
      if (request.active) go('S08', room);
    });
  }

  Future<void> _delete(bool both) async {
    final i = _permitted(ItemAction.remove);
    if (both && !i.removeForAll) throw FeatureIssue.denied;
    _close();
    check(
      await client.base.removeFromLibrary(
        room,
        i.message,
        both,
        i.version,
        operation(),
      ),
    );
  }

  Future<void> _loadTargets(LibraryItem item) => _request((request) async {
    if (_permitted(ItemAction.forward) != item || !request.active) {
      throw FeatureIssue.denied;
    }
    final targets = await require(bridge).targets(session, item, request);
    if (!request.active) return;
    final frozen = List<Destination>.unmodifiable(targets);
    if (live &&
        _selected == item &&
        _items.contains(item) &&
        item.actions.contains(ItemAction.forward) &&
        request.active) {
      _targets = frozen;
    }
  });

  Future<void> _forward(Destination to) =>
      _request((request) => _reuse(to, request));

  Future<void> _reuse(Destination to, LibraryRequest request) async {
    final i = _permitted(ItemAction.forward);
    if (!to.kinds.contains(i.kind) ||
        to.version <= 0 ||
        to.id.isEmpty ||
        !(_targets?.contains(to) ?? false))
      throw FeatureIssue.denied;
    final media = client.base.media, targets = _targets, owner = session;
    final turn = media.bindTurn(), initialRoom = room, epoch = owner.epoch;
    bool current() =>
        request.active &&
        live &&
        turn() &&
        identical(session, owner) &&
        identical(client.base.media, media) &&
        room == initialRoom &&
        _selected == i &&
        _items.contains(i) &&
        identical(_targets, targets) &&
        i.actions.contains(ItemAction.forward) &&
        to.kinds.contains(i.kind) &&
        (targets?.contains(to) ?? false) &&
        epoch == owner.epoch &&
        request.active;
    if (i.reference.isEmpty || i.epoch <= 0 || !current())
      throw FeatureIssue.denied;
    final op = operation(), adapter = require(bridge);
    if (!current()) throw FeatureIssue.denied;
    final rebound = await adapter.rebind(owner, i, to, op, request);
    if (rebound == null) throw FeatureIssue.denied;
    try {
      if (!current()) throw FeatureIssue.denied;
      final sent = require(
        await client.base.reuse(
          i.reference,
          to.id,
          to.version,
          op,
          i.kind,
          rebound,
          origin: current,
        ),
      );
      check(
        current() &&
            sent.receipt.isNotEmpty &&
            sent.sequence > 0 &&
            sent.reference.isNotEmpty &&
            sent.reference != i.reference,
      );
      if (!request.active) return;
      _targets = null;
      feedback(t('Đã xác nhận chuyển tiếp.', 'Forwarding confirmed.'));
    } finally {
      if (rebound.envelope.isNotEmpty) media.port.release(rebound.envelope);
    }
  }

  Future<void> _share(FileView expected) async {
    _permitted(ItemAction.share);
    if (!_visible(expected)) throw FeatureIssue.denied;
    check(await viewer.share(explicit: true));
  }

  LibraryItem? _next(LibraryItem i) {
    if (i.album == null || i.album!.isEmpty) return null;
    for (final other in _items.skip(_items.indexOf(i) + 1)) {
      if (other.album == i.album &&
          other.kind == 'video' &&
          other.actions.contains(ItemAction.open))
        return other;
    }
    return null;
  }

  void _control(FileView expected, Player command, [double amount = 0]) {
    if (!live || busy) return;
    try {
      _permitted(ItemAction.open);
      if (!_visible(expected)) return;
      check(viewer.control(command, amount: amount));
      if (command == Player.fullscreen) change(() => _full = !_full);
    } catch (_) {
      feedback(issue(FeatureIssue.unavailable), failed: true);
    }
  }

  Widget _seekBar(FileView file, double length) {
    final value = _seek.clamp(0.0, length);
    String stamp(double time) {
      final seconds = time.round();
      final text = _elapsed(seconds);
      return seconds >= 3600 ? text.padLeft(8, '0') : text;
    }

    final duration = stamp(length);
    String target(double time) =>
        '${t('Tua đến', 'Seek to')} ${stamp(time)} / $duration';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ExcludeSemantics(child: hint(target(value))),
        Slider(
          value: value,
          max: length,
          label: stamp(value),
          semanticFormatterCallback: target,
          onChanged: (n) => change(() => _seek = n),
          onChangeEnd: (n) => _control(file, Player.seek, n),
        ),
      ],
    );
  }

  // The keyed layout survives a resize, but each video has its own gestures.
  final _videoSide = Expando<Player>();
  final _videoPointers = Expando<Set<int>>();

  List<Widget> _surface(FileView file, LibraryItem i) {
    if (!_visible(file)) return [hint(issue(FeatureIssue.denied))];
    if (file.format == Format.metadata)
      return [hint(issue(FeatureIssue.unsupported))];
    if (file.format == Format.archive)
      return [
        if (file.children.isEmpty) hint(t('Tệp nén rỗng', 'Empty archive')),
        for (final child in file.children)
          row(
            Icons.insert_drive_file_outlined,
            child.name,
            _bytes(child.bytes),
            () => act(() => _child(file, child)),
          ),
      ];
    final renderer = bridge;
    if (!_visible(file)) return [hint(issue(FeatureIssue.denied))];
    final surface = renderer?.render(session, file);
    if (!_visible(file)) return [hint(issue(FeatureIssue.denied))];
    final video = file.format == Format.video,
        player = video || file.format == Format.audio;
    final next = _next(i);
    final length = renderer?.duration(session, file)?.inSeconds.toDouble() ?? 0;
    if (!_visible(file)) return [hint(issue(FeatureIssue.denied))];
    return [
      if (surface != null)
        LayoutBuilder(
          key: video ? ObjectKey(file) : null,
          builder: (context, size) {
            // The second down supplies only the side. A pinch can still win.
            final pointers = _videoPointers[context] ??= <int>{};
            final content = SizedBox(
              height: _full
                  ? MediaQuery.sizeOf(context).height * .68
                  : size.maxWidth * .65,
              child: surface,
            );
            return GestureDetector(
              onDoubleTapDown: video
                  ? (d) {
                      if (pointers.length > 1) return;
                      _videoSide[context] = d.localPosition.dx < size.maxWidth / 2
                          ? Player.back10
                          : Player.ahead10;
                    }
                  : null,
              onDoubleTapCancel: video ? () => _videoSide[context] = null : null,
              onDoubleTap: video
                  ? () {
                      final command = _videoSide[context];
                      _videoSide[context] = null;
                      if (context.mounted && command != null) {
                        _control(file, command);
                      }
                    }
                  : null,
              onScaleStart: (_) {
                _videoSide[context] = null;
                _scale = 1;
              },
              onScaleUpdate: (d) {
                if (video && d.pointerCount >= 2) {
                  _scale = d.scale;
                  _control(file, Player.zoom, _scale);
                }
              },
              onScaleEnd: (d) {
                if (_scale != 1 || busy || !_visible(file)) return;
                final v = d.velocity.pixelsPerSecond;
                if (v.dy > 450) {
                  change(_close);
                } else if (v.dx < -450 && next != null) {
                  act(() => _open(next: next));
                }
              },
              child: video
                  ? Listener(
                      onPointerDown: (event) {
                        pointers.add(event.pointer);
                        if (pointers.length > 1) _videoSide[context] = null;
                      },
                      onPointerUp: (event) => pointers.remove(event.pointer),
                      onPointerCancel: (event) {
                        pointers.remove(event.pointer);
                        _videoSide[context] = null;
                      },
                      child: content,
                    )
                  : content,
            );
          },
        )
      else if (file.format != Format.audio)
        hint(issue(FeatureIssue.unavailable)),
      if (player) ...[
        flow([
          action(
            Icons.play_arrow_rounded,
            t('Phát', 'Play'),
            () => _control(file, Player.play),
            main: true,
          ),
          action(
            Icons.pause,
            t('Tạm dừng', 'Pause'),
            () => _control(file, Player.pause),
          ),
          action(Icons.replay_10, '−10 s', () => _control(file, Player.back10)),
          action(
            Icons.forward_10,
            '+10 s',
            () => _control(file, Player.ahead10),
          ),
          action(
            Icons.volume_up_outlined,
            t('Âm thanh', 'Sound'),
            () => _control(file, Player.mute),
          ),
        ]),
        if (length > 0) _seekBar(file, length),
        flow([
          for (final speed in [.5, 1.0, 1.5, 2.0])
            action(
              Icons.speed,
              '$speed×',
              () => _control(file, Player.speed, speed),
            ),
          if (video) ...[
            action(
              Icons.fullscreen,
              t('Toàn màn hình', 'Fullscreen'),
              () => _control(file, Player.fullscreen),
            ),
            action(
              Icons.screen_rotation,
              t('Xoay ngang', 'Landscape'),
              () => _control(file, Player.landscape),
            ),
            if (next != null)
              action(
                Icons.skip_next,
                t('Video kế', 'Next video'),
                () => act(() async {
                  if (_visible(file)) await _open(next: next);
                }),
              ),
          ],
        ]),
      ],
    ];
  }

  List<Widget> _detail(LibraryItem i) {
    final view = _view;
    if (view != null && !_visible(view))
      return [hint(issue(FeatureIssue.denied))];
    final a = i.actions;
    return [
      heading(view?.name ?? i.title),
      hint(i.subtitle),
      if (view != null)
        ..._surface(view, i)
      else if (a.contains(ItemAction.open))
        action(
          Icons.visibility_outlined,
          t('Mở trong UltraTel', 'Open in UltraTel'),
          () => act(_open),
          main: true,
        ),
      if (!_full)
        flow([
          if (a.contains(ItemAction.source))
            action(
              Icons.chat_outlined,
              t('Đến tin gốc', 'Go to source'),
              bridge == null ? null : () => act(_source),
            ),
          if (view != null && a.contains(ItemAction.share))
            action(
              Icons.ios_share,
              t('Chia sẻ', 'Share'),
              () => ask(
                t(
                  'Xuất sang ứng dụng khác? Không thể thu hồi bản bên ngoài.',
                  'Share outside UltraTel? External copies cannot be recalled.',
                ),
                () => act(() => _share(view)),
              ),
            ),
          if (a.contains(ItemAction.forward))
            action(
              Icons.forward_outlined,
              t('Chuyển tiếp', 'Forward'),
              bridge == null ? null : () => act(() => _loadTargets(i)),
            ),
          if (a.contains(ItemAction.remove))
            for (final both in [false, if (i.removeForAll) true])
              action(
                Icons.delete_outline,
                both
                    ? t('Xóa cho mọi người', 'Delete for everyone')
                    : t('Xóa phía tôi', 'Delete for me'),
                () => ask(
                  both
                      ? t(
                          'Xóa tin cho mọi người?',
                          'Delete message for everyone?',
                        )
                      : t(
                          'Chỉ xóa tin phía bạn?',
                          'Delete message just for you?',
                        ),
                  () => act(() => _delete(both)),
                ),
                danger: true,
              ),
        ]),
      if (_targets case final list?) ...[
        if (list.isEmpty)
          hint(t('Không có đích phù hợp.', 'No eligible destinations.')),
        for (final dest in list.where((d) => d.kinds.contains(i.kind)))
          row(
            Icons.forward,
            dest.title,
            '',
            () => ask(
              '${t('Chuyển tiếp tới', 'Forward to')} ${dest.title}?',
              () => act(() => _forward(dest)),
            ),
          ),
      ],
      action(
        Icons.close,
        t('Đóng trình xem', 'Close viewer'),
        () => change(_close),
      ),
    ];
  }

  String _empty(bool filtering) {
    final kind = switch (_category) {
      'file' => t('tệp', 'files'),
      'link' => t('liên kết', 'links'),
      'voice' => t('tin thoại', 'voice messages'),
      _ => t('ảnh hoặc video', 'photos or videos'),
    };
    if (filtering) {
      if (_cursor == null) {
        return t('Không có $kind phù hợp.', 'No matching $kind.');
      }
      return t(
        'Chưa thấy $kind phù hợp. Chọn Xem thêm để tìm tiếp.',
        'No matching $kind loaded. Select Load more to keep looking.',
      );
    }
    return _cursor != null
        ? t('Trang này chưa có $kind.', 'No $kind on this page.')
        : t(
            'Chưa có $kind trong cuộc trò chuyện này.',
            'No $kind in this chat yet.',
          );
  }

  @override
  List<Widget> contents() {
    if (_selected case final i?) return _detail(i);
    final loaded = demo ? _samples.library : _items;
    final query = _filter.text.trim();
    final term = query.isEmpty ? '' : Folded(query).value.trim();
    final items = query.isEmpty
        ? loaded
        : [
            for (final i in loaded)
              if (term.isNotEmpty && Folded(i.title).value.contains(term)) i,
          ];
    return [
      if (room.isNotEmpty || demo)
        action(
          Icons.add_photo_alternate_outlined,
          t('Thêm ảnh, video hoặc tệp', 'Add photos, video or files'),
          () => go('S11', room),
          main: true,
        ),
      options(
        {
          'visual': t('Ảnh / Video', 'Photos / Video'),
          'file': t('Tệp', 'Files'),
          'link': t('Liên kết', 'Links'),
          'voice': t('Tin thoại', 'Voice'),
        },
        _category,
        (k) {
          if (k != _category) _filter.clear();
          _category = k;
          release();
          scheduleMicrotask(() => act(load));
        },
      ),
      Row(
        children: [
          Expanded(
            child: input(
              _filter,
              t('Tìm theo tên', 'Search titles'),
              changed: (_) => change(() {}),
            ),
          ),
          if (_filter.text.isNotEmpty)
            IconButton(
              tooltip: t('Xóa từ khóa', 'Clear search'),
              onPressed: busy || !live ? null : () => change(_filter.clear),
              icon: const Icon(Icons.clear),
            ),
        ],
      ),
      if (query.isNotEmpty)
        Semantics(
          liveRegion: true,
          child: hint(
            t(
              'Hiển thị ${items.length} trong ${loaded.length} mục đã tải.',
              'Showing ${items.length} of ${loaded.length} loaded items.',
            ),
          ),
        ),
      if (items.isEmpty && !busy && !error)
        Semantics(liveRegion: true, child: hint(_empty(query.isNotEmpty))),
      for (final i in items)
        row(
          switch (i.kind) {
            'image' => Icons.image_outlined,
            'video' => Icons.movie_outlined,
            'link' => Icons.link,
            'voice' => Icons.graphic_eq,
            _ => Icons.description_outlined,
          },
          i.title,
          i.subtitle,
          () => change(() => _selected = i),
          hold: () => change(() => _selected = i),
        ),
      if (_cursor != null)
        action(
          Icons.expand_more,
          t('Xem thêm', 'Load more'),
          () => act(() => _fetch(more: true)),
        ),
    ];
  }
}
