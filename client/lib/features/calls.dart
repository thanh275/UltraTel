part of 'pane.dart';

class _Call extends _Panel {
  CallsController get calls => client.calls;
  RoomsController get rooms => client.rooms;
  ConferencePort? get bridge => port<ConferencePort>();
  bool get group => w.screen == 'S17';
  Timer? _clock;
  String? _name, _self;
  bool _knownCall = false, _devices = false, _ending = false;
  int _page = 0;
  // The call clock rebuilds the grid even during a slow swipe.
  double? _swipeOrigin;
  TeamView? _team;
  List<TeamView>? _shared;
  final _invite = <String>{};
  late final _ringSearch = field();
  Set<String> _tracks = {};
  Object? _trackKey, _trackRequest;
  bool _isSame(CallState x) =>
      live &&
      calls.current?.call == x.call &&
      calls.current?.revision == x.revision;
  @override
  void release() {
    _clock?.cancel();
    _invite.clear();
    _team = null;
    _name = null;
    _shared = null;
    _self = null;
    _trackKey = null;
    _trackRequest = null;
    _tracks = {};
  }

  @override
  Future<void> load() async {
    _clock ??= Timer.periodic(const Duration(seconds: 1), (_) {
      if (live) setState(() {});
    });
    _invite.clear();
    _shared = null;
    _team = null;
    _devices = false;
    _name = null;
    _self = require(await session.withSession<String>((s) async => s.account));
    final x = calls.current;
    if (x != null) calls.stage.minimize(false);
    if (calls.prompt(room) != null || rooms.offer(room) != null) {
      _knownCall = true;
      return;
    }
    if (x != null) {
      _knownCall = true;
      check(await calls.refresh(x.call));
      return;
    }
    if (_knownCall || room.isEmpty) return;
    final h = require(await client.base.chat.messages.header(room));
    if (h['chat'] != room ||
        h['kind'] != (group ? 'group' : 'direct') ||
        h['can_call'] != true ||
        h['name'] is! String)
      throw FeatureIssue.denied;
    if (group && port<TeamPort>() != null) {
      final g = require(await port<TeamPort>()!.team(session, room));
      if (!_validTeam(g, room) || !g.canCall || g.self != _self)
        throw FeatureIssue.denied;
      _team = g;
    }
    _name = h['name'] as String;
  }

  @override
  bool popLocal() {
    if (_shared == null &&
        !_devices &&
        (_team == null || calls.current == null))
      return false;
    change(() {
      _shared = null;
      _devices = false;
      _invite.clear();
      if (calls.current != null) _team = null;
    });
    return true;
  }

  Future<void> _start(String mode) async {
    if (_name == null || calls.current != null || !calls.port.protectedMedia)
      throw FeatureIssue.unavailable;
    if (group && _invite.isNotEmpty && _team == null) throw FeatureIssue.denied;
    final ok = group
        ? await rooms.open(room, mode, _invite.toList())
        : await calls.start(room, mode);
    check(ok);
    _knownCall = true;
    _team = null;
    _invite.clear();
  }

  Future<void> _answer(
    Incoming? ring,
    CallState? offer,
    CallState? prior,
  ) async {
    if (calls.current?.call != prior?.call || calls.needsPin)
      throw FeatureIssue.denied;
    if (ring != null) {
      if (calls.prompt(ring.id)?.revision != ring.revision)
        throw FeatureIssue.denied;
      check(await calls.answer(ring.id, endCurrent: prior != null));
    } else {
      final x = require(offer);
      if (rooms.offer(x.call)?.revision != x.revision)
        throw FeatureIssue.denied;
      check(await rooms.join(x.call, x.revision, replace: prior != null));
      rooms.forget(x.call);
    }
    _team = null;
    _invite.clear();
    _knownCall = true;
  }

  Widget _incoming(Incoming? ring, CallState? offer, CallState? prior) {
    final video = (ring?.mode ?? offer?.mode) == 'video';
    final full =
        offer != null && offer.participants.length >= (video ? 10 : 20);
    final label = prior != null
        ? t('Kết thúc và nghe máy', 'End & answer')
        : ring == null
        ? t('Tham gia', 'Join')
        : t('Nghe máy', 'Answer');
    void accept() => act(() => _answer(ring, offer, prior));
    return box([
      heading(ring?.caller ?? t('Lời mời gọi nhóm', 'Group call invitation')),
      Text(
        video
            ? t('Cuộc gọi video', 'Video call')
            : t('Cuộc gọi thoại', 'Audio call'),
      ),
      if (full) hint(issue(FeatureIssue.full)),
      flow([
        action(
          Icons.call,
          label,
          full || calls.needsPin || !calls.port.protectedMedia
              ? null
              : prior == null
              ? accept
              : () => ask(
                  t(
                    'Kết thúc cuộc hiện tại để nghe cuộc mới?',
                    'End the current call to answer this one?',
                  ),
                  accept,
                ),
          main: true,
        ),
        if (ring != null)
          action(
            Icons.call_end,
            t('Từ chối', 'Decline'),
            () => act(() async {
              check(await calls.decline(ring.id));
              _knownCall = true;
            }),
            danger: true,
          )
        else
          action(
            Icons.close,
            t('Bỏ qua', 'Dismiss'),
            () => change(() {
              rooms.forget(offer!.call);
              _knownCall = true;
            }),
          ),
      ]),
    ], accent: true);
  }

  Future<void> _end(CallState x) async {
    if (!live || _ending) return;
    final ctl = calls;
    if (!identical(ctl.current, x)) return;
    final finish = ctl.endCleanupFor(x);
    if (finish == null) return;
    setState(() {
      _ending = true;
      _knownCall = true;
    });
    try {
      check(await ctl.end().timeout(const Duration(seconds: 8)));
    } catch (_) {
      if (live) feedback(issue(FeatureIssue.unconfirmed), failed: true);
    } finally {
      finish();
      if (live) setState(() => _ending = false);
    }
  }

  @override
  Widget? get footer {
    final x = demo ? _samples.call(group) : calls.current;
    if (x == null) return null;
    final label = x.group
        ? t('Rời cuộc gọi', 'Leave call')
        : t('Kết thúc', 'End call');
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 8),
      child: SizedBox(
        width: double.infinity,
        child: FilledButton.icon(
          onPressed: demo || _ending ? null : () => _end(x),
          style: FilledButton.styleFrom(
            backgroundColor: colors.error,
            foregroundColor: colors.onError,
            minimumSize: const Size(48, 48),
          ),
          icon: const Icon(Icons.call_end_rounded),
          label: Text(label),
        ),
      ),
    );
  }

  bool _canAccess(CallState x, String device) =>
      _isSame(x) &&
      !demo &&
      !calls.needsPin &&
      calls.current?.seat == x.seat &&
      calls.current?.mode == x.mode &&
      (device == 'input' ||
          (device == 'camera' && x.mode == 'video' && bridge != null) ||
          (device == 'headset' &&
              _devices &&
              !platform.kIsWeb &&
              platform.defaultTargetPlatform == platform.TargetPlatform.android));

  Future<void> _access(CallState x, String device) async {
    if (!_canAccess(x, device)) throw FeatureIssue.denied;
    if (platform.kIsWeb ||
        !const {
          platform.TargetPlatform.android,
          platform.TargetPlatform.iOS,
          platform.TargetPlatform.macOS,
        }.contains(platform.defaultTargetPlatform)) {
      return;
    }
    final bool? granted;
    try {
      granted = await const MethodChannel('app.ultratel/window')
          .invokeMethod<bool>('callAccess', device)
          .timeout(const Duration(seconds: 45));
    } catch (_) {
      throw FeatureIssue.permission;
    }
    if (!_canAccess(x, device)) throw FeatureIssue.denied;
    if (granted != true) throw FeatureIssue.permission;
  }

  void _command(CallState x, Future<bool> Function() send) {
    act(() async {
      if (!_isSame(x)) throw FeatureIssue.denied;
      check(await send());
    });
  }

  Future<void> _choose(CallState x) async {
    _invite.clear();
    _shared = null;
    _team = null;
    if (x.group) {
      final data = require(
        await require(port<TeamPort>()).team(session, x.room),
      );
      if (!_isSame(x) || !_validTeam(data, x.room) || data.self != _self)
        throw FeatureIssue.denied;
      _team = data;
    } else {
      final items = await require(bridge).sharedGroups(session, x);
      if (!_isSame(x)) throw FeatureIssue.denied;
      _shared = items
          .where(
            (g) =>
                _validTeam(g, g.id) &&
                g.canCall &&
                g.self == _self &&
                x.participants.every((p) => g.members.any((m) => m.id == p.id)),
          )
          .toList();
    }
  }

  Future<void> _inviteMore(CallState x, TeamView g) async {
    if (!_isSame(x) || _invite.isEmpty || g != _team) throw FeatureIssue.denied;
    final ids = _invite.toList();
    if (x.group) {
      check(await rooms.invite(ids));
    } else {
      check(await rooms.expand(g.id, ids));
      go('S17', g.id);
    }
    _invite.clear();
    _team = null;
    _shared = null;
  }

  Widget _picker(TeamView g, CallState? x) {
    final people = g.members.where(
      (m) =>
          m.id != g.self &&
          !(x?.participants.any((p) => p.id == m.id) ?? false),
    );
    // Search only the eligible names. Selections outlive the visible subset.
    final eligible = people.toList(growable: false);
    final query = _ringSearch.text.trim();
    final term = Folded(query).value.trim();
    final matches = query.isEmpty
        ? eligible
        : eligible
              .where(
                (m) => term.isNotEmpty && Folded(m.name).value.contains(term),
              )
              .toList(growable: false);
    final selected = _invite.length;
    final shown = matches.length, total = eligible.length;
    return box([
      heading(t('Chọn người đổ chuông', 'Choose whom to ring')),
      hint(
        t(
          'Người khác trong nhóm vẫn có thể tham gia nếu còn chỗ.',
          'Other members can join while space remains.',
        ),
      ),
      if (eligible.isNotEmpty || _ringSearch.text.isNotEmpty)
        input(
          _ringSearch,
          t('Tìm theo tên', 'Find by name'),
          changed: (_) => change(() {}),
        ),
      flow([
        Semantics(
          container: true,
          liveRegion: true,
          child: hint(
            t(
              'Đã chọn $selected người. Hiển thị $shown trong số $total.',
              '$selected selected. Showing $shown of $total.',
            ),
          ),
        ),
        if (_ringSearch.text.isNotEmpty)
          IconButton(
            tooltip: t('Xóa từ khóa', 'Clear search'),
            onPressed: busy || !live ? null : () => change(_ringSearch.clear),
            icon: const Icon(Icons.clear),
          ),
      ]),
      if (eligible.isEmpty)
        hint(t('Không còn người để mời.', 'Nobody else to invite.'))
      else if (matches.isEmpty)
        hint(
          t(
            'Không có tên phù hợp. Thử nhập một phần tên hoặc xóa từ khóa.',
            'No matching names. Try part of a name or clear the search.',
          ),
        ),
      for (final m in matches)
        CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(m.name),
          value: _invite.contains(m.id),
          onChanged: busy || demo
              ? null
              : (v) => change(() {
                  if (v == true) {
                    _invite.add(m.id);
                  } else {
                    _invite.remove(m.id);
                  }
                }),
        ),
      if (x != null)
        flow([
          action(
            Icons.person_add_alt,
            t('Mời', 'Invite'),
            _invite.isEmpty
                ? null
                : () => ask(
                    x.group
                        ? t('Gửi lời mời?', 'Send invitations?')
                        : t(
                            'Kết thúc cuộc riêng và mời lại vào cuộc nhóm mới?',
                            'End the private call and re-invite to a group call?',
                          ),
                    () => act(() => _inviteMore(x, g)),
                  ),
            main: true,
          ),
          action(Icons.close, t('Hủy', 'Cancel'), back),
        ]),
    ]);
  }

  String _phase(String phase) => switch (phase) {
    'ringing' => t('Đang đổ chuông', 'Ringing'),
    'connecting' => t('Đang kết nối', 'Connecting'),
    'active' => t('Đang gọi', 'In call'),
    'reconnecting' => t('Đang kết nối lại...', 'Reconnecting…'),
    _ => t('Đã kết thúc', 'Ended'),
  };
  int _rank(Participant p, CallView? info) => switch (p.role) {
    'owner' => 4,
    'deputy' => 3,
    'member' => p.id == info?.starter ? 2 : 1,
    _ => 0,
  };
  String _label(Participant p, CallView? info) => p.id == _self
      ? t('Bạn', 'You')
      : info?.names[p.id] ?? t('Người tham gia', 'Participant');
  Widget _person(
    CallState x,
    Participant p,
    CallView? info, {
    bool big = false,
    bool talking = false,
  }) {
    final name = _label(p, info);
    final video =
        !demo &&
            x.mode == 'video' &&
            p.camera &&
            (!x.group || _tracks.contains(p.id))
        ? bridge?.videoSurface(session, x, p.id)
        : null;
    return Material(
      color: big ? colors.primaryContainer : colors.surfaceContainerHighest,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(
          color: talking ? colors.primary : colors.outlineVariant,
          width: talking ? 2 : 1,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        fit: StackFit.expand,
        children: [
          video ??
              Center(
                child: Icon(
                  Icons.person_rounded,
                  size: big ? 72 : 40,
                  color: colors.primary,
                ),
              ),
          Align(
            alignment: Alignment.bottomCenter,
            child: ColoredBox(
              color: colors.surface.withValues(alpha: .94),
              child: Padding(
                padding: const EdgeInsets.all(6),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(p.mic ? Icons.mic : Icons.mic_off, size: 16),
                    const SizedBox(width: 4),
                    Flexible(
                      child: Text(
                        name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _direct(CallState x, CallView? info) {
    final own = x.participants
        .where((p) => p.id == (demo ? 'self' : _self))
        .firstOrNull;
    final other = x.participants
        .where((p) => p.id != (demo ? 'self' : _self))
        .firstOrNull;
    final stage = demo ? null : calls.stage;
    final large = stage?.swapped == true ? own : other,
        small = stage?.swapped == true ? other : own;
    return LayoutBuilder(
      builder: (context, b) {
        final width = b.maxWidth,
            height = (width * .89).clamp(200.0, 420.0),
            wide = width > height;
        final tw = (width * .32).clamp(80.0, 146.0), th = height * .4;
        return SizedBox(
          height: height,
          child: Stack(
            fit: StackFit.expand,
            children: [
              GestureDetector(
                onTap: () => change(() => stage?.tap()),
                child: large == null
                    ? box([
                        const Icon(Icons.person_outline_rounded, size: 72),
                        Center(
                          child: heading(
                            _name ?? t('Cuộc gọi riêng', 'Private call'),
                          ),
                        ),
                      ])
                    : _person(x, large, info, big: true),
              ),
              if (small != null && x.mode == 'video')
                Positioned(
                  left: (width - tw) * (stage?.x ?? 1),
                  top: (height - th) * (stage?.y ?? 1),
                  width: tw,
                  height: th,
                  child: GestureDetector(
                    onTap: () => change(() => stage?.tap(tile: true)),
                    onPanUpdate: (d) => change(
                      () => stage?.layout(
                        stage.x + d.delta.dx / (width - tw),
                        stage.y + d.delta.dy / (height - th),
                        landscape: wide,
                      ),
                    ),
                    child: _person(x, small, info),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }

  void _subscribe(CallState x, Panel panel) {
    if (demo || x.mode != 'video' || bridge == null) {
      _trackKey = null;
      _trackRequest = null;
      _tracks = {};
      return;
    }
    final epoch = session.epoch;
    final key = (
      epoch,
      x.call,
      x.room,
      x.seat,
      x.revision,
      x.mode,
      panel.page,
      panel.items.map((e) => '${e.id.length}:${e.id}').join(),
    );
    if (key == _trackKey) return;
    final request = Object();
    _trackKey = key;
    _trackRequest = request;
    _tracks = {};
    bool current() =>
        identical(_trackRequest, request) &&
        _isSame(x) &&
        session.epoch == epoch &&
        calls.current?.room == x.room &&
        calls.current?.seat == x.seat &&
        calls.current?.mode == x.mode &&
        !demo &&
        bridge != null;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!current()) return;
      try {
        final ids = await rooms.subscribe(panel);
        if (current()) setState(() => _tracks = ids.toSet());
      } catch (_) {
        if (current()) feedback(issue(FeatureIssue.unavailable), failed: true);
      }
    });
  }

  List<Widget> _grid(CallState x, CallView? info, int rank) {
    final wide = MediaQuery.orientationOf(context) == Orientation.landscape;
    final panel = demo
        ? _samples.panel
        : rooms.roster(info?.speaker, _page, landscape: wide);
    _subscribe(x, panel);
    final pinned = demo ? null : rooms.pinned;
    final speaker = !demo && rooms.speaker;
    final pin = t('Ghim', 'Pin'), unpin = t('Bỏ ghim', 'Unpin');
    final requested = _page;
    bool canSwipe() =>
        !busy &&
        panel.pages > 1 &&
        _isSame(x) &&
        calls.current?.room == x.room &&
        calls.current?.seat == x.seat &&
        _page == requested &&
        rooms.pinned == pinned &&
        rooms.speaker == speaker;
    return [
      flow([
        action(
          Icons.grid_view_rounded,
          t('Lưới', 'Grid'),
          () => change(() {
            rooms.speaker = false;
            rooms.pin(null);
          }),
          main: pinned == null && !speaker,
        ),
        action(
          Icons.record_voice_over_outlined,
          t('Người nói', 'Speaker'),
          info == null
              ? null
              : () => change(() {
                  rooms.speaker = true;
                  rooms.pin(null);
                }),
          main: pinned == null && speaker,
        ),
        if (panel.pages > 1) ...[
          action(
            Icons.chevron_left,
            t('Trang trước', 'Previous page'),
            panel.page == 0 ? null : () => change(() => _page = panel.page - 1),
          ),
          Semantics(
            liveRegion: true,
            child: Text(
              t(
                'Trang ${panel.page + 1} trên ${panel.pages}',
                'Page ${panel.page + 1} of ${panel.pages}',
              ),
            ),
          ),
          action(
            Icons.chevron_right,
            t('Trang sau', 'Next page'),
            panel.page + 1 >= panel.pages
                ? null
                : () => change(() => _page = panel.page + 1),
          ),
        ],
      ]),
      LayoutBuilder(
        builder: (context, b) {
          // Reflow this page without changing the roster or subscriptions.
          const gap = 8.0;
          final text = MediaQuery.textScalerOf(context).scale(16);
          final minWidth = 56 + 5 * text;
          final capacity = ((b.maxWidth + gap) / (minWidth + gap)).floor();
          final small = panel.items.where((item) => !item.large).length;
          final limit = small < panel.columns ? small : panel.columns;
          final cols = capacity.clamp(1, limit == 0 ? 1 : limit);
          final width = (b.maxWidth - gap * (cols - 1)) / cols;
          // Leave the centered avatar clear of the bottom name strip.
          final extra = text > 16 ? (text - 16) * 3 : 0.0;
          final height = (width * (wide ? 9 / 16 : 3 / 4))
                  .clamp(112.0, wide ? 160.0 : 200.0) +
              extra;
          final focusHeight = (b.maxWidth * 9 / 16)
                  .clamp(184.0, wide ? 240.0 : 320.0) +
              extra;
          final tiles = Wrap(
            alignment: WrapAlignment.center,
            spacing: gap,
            runSpacing: gap,
            children: [
              for (final item in panel.items)
                if (x.participants.where((p) => p.id == item.id).firstOrNull
                    case final person?)
                  SizedBox(
                    width: item.large ? b.maxWidth : width,
                    height: item.large ? focusHeight : height,
                    child: Semantics(
                      button: true,
                      selected: pinned == person.id,
                      onTapHint: pinned == person.id ? unpin : pin,
                      child: GestureDetector(
                        onTap: () => change(() => rooms.pin(person.id)),
                        child: _person(
                          x,
                          person,
                          info,
                          big: item.large,
                          talking: item.highlighted,
                        ),
                      ),
                    ),
                  ),
            ],
          );
          if (!canSwipe()) return tiles;
          // A new call, page or focus invalidates a drag still in flight.
          final leg = (x.call, x.room, x.seat, x.revision);
          final page = (requested, panel.page, panel.pages, wide);
          final focus = pinned ?? (speaker ? info?.speaker : null);
          return GestureDetector(
            key: ValueKey((leg, page, pinned, speaker, focus)),
            excludeFromSemantics: true,
            onHorizontalDragDown: (d) => _swipeOrigin = d.globalPosition.dx,
            onHorizontalDragCancel: () => _swipeOrigin = null,
            onHorizontalDragEnd: (d) {
              final origin = _swipeOrigin;
              _swipeOrigin = null;
              if (origin == null || !context.mounted || !canSwipe()) return;
              final travel = d.globalPosition.dx - origin;
              final speed = d.primaryVelocity ?? 0;
              if (travel.abs() < 48 && speed.abs() < 350) return;
              final motion = travel.abs() >= 48 ? travel : speed;
              final next = panel.page + (motion < 0 ? 1 : -1);
              if (next >= 0 && next < panel.pages) {
                change(() => _page = next);
              }
            },
            child: Listener(
              // An accepted drag may end even when the pointer was cancelled.
              onPointerCancel: (_) => _swipeOrigin = null,
              child: tiles,
            ),
          );
        },
      ),
      for (final p in x.participants)
        if (panel.items.any((item) => item.id == p.id))
          flow([
            action(
              pinned == p.id ? Icons.push_pin : Icons.push_pin_outlined,
              '${pinned == p.id ? unpin : pin} · ${_label(p, info)}',
              () => change(() => rooms.pin(p.id)),
              main: pinned == p.id,
            ),
            if (rank >= 2 &&
                _rank(p, info) > 0 &&
                rank > _rank(p, info) &&
                p.id != _self) ...[
              action(
                p.mic ? Icons.mic_off : Icons.mic_none,
                p.mic
                    ? t('Tắt mic', 'Mute')
                    : t('Yêu cầu bật mic', 'Ask to unmute'),
                () => _command(
                  x,
                  () =>
                      rooms.manage(p.mic ? 'mute' : 'requestMic', target: p.id),
                ),
              ),
              action(
                Icons.person_remove_outlined,
                t('Loại khỏi cuộc gọi', 'Remove from call'),
                () => ask(
                  '${t('Loại', 'Remove')} ${_label(p, info)}?',
                  () => _command(x, () => rooms.manage('remove', target: p.id)),
                ),
                danger: true,
              ),
            ],
          ]),
    ];
  }

  List<Widget> _settings(CallState x, CallView? info) {
    if (demo) return [];
    final result = <Widget>[];
    if (!platform.kIsWeb &&
        platform.defaultTargetPlatform == platform.TargetPlatform.android) {
      result.add(
        action(
          Icons.headset_mic_outlined,
          t('Cho phép truy cập tai nghe', 'Allow headset access'),
          () => act(() async {
            await _access(x, 'headset');
            if (_canAccess(x, 'headset')) change(() {});
          }),
        ),
      );
    }
    for (final e in {
      'input': t('Micro', 'Microphone'),
      'output': t('Loa / tai nghe', 'Speaker / headset'),
      if (x.mode == 'video') 'camera': t('Camera', 'Camera'),
    }.entries) {
      final devices = calls.port.available(e.key).toList();
      result.add(heading(e.value));
      if (devices.isEmpty) result.add(hint(issue(FeatureIssue.permission)));
      result.add(
        flow([
          for (final (i, id) in devices.indexed)
            action(
              calls.stage.selected[e.key] == id
                  ? Icons.check_circle_outline
                  : Icons.radio_button_off,
              info?.deviceNames[id] ?? '${e.value} ${i + 1}',
              () => act(() async {
                if (!_isSame(x)) throw FeatureIssue.denied;
                check(calls.stage.selectDevice(e.key, id));
              }),
            ),
        ]),
      );
    }
    return result;
  }

  // Keep mic and camera ahead of the scrolling stage, including narrow calls.
  Widget _primaryControls(CallState x, CallView? info) {
    final video = x.mode == 'video';
    return flow([
      if (info?.mic != true)
        action(
          Icons.mic,
          t('Bật mic', 'Unmute'),
          () => _command(x, () async {
            await _access(x, 'input');
            if (!_canAccess(x, 'input')) throw FeatureIssue.denied;
            return calls.microphone(true);
          }),
        ),
      if (info?.mic != false)
        action(
          Icons.mic_off,
          t('Tắt mic', 'Mute'),
          () => _command(x, () => calls.microphone(false)),
        ),
      if (video) ...[
        if (!demo && bridge == null) hint(issue(FeatureIssue.unavailable)),
        if (info?.camera != true && (demo || bridge != null))
          action(
            Icons.videocam_outlined,
            t('Bật camera', 'Camera on'),
            () => _command(x, () async {
              await _access(x, 'camera');
              if (!_canAccess(x, 'camera')) throw FeatureIssue.denied;
              return calls.toggleCamera(true);
            }),
          ),
        if (info?.camera != false)
          action(
            Icons.videocam_off_outlined,
            t('Tắt camera', 'Camera off'),
            () => _command(x, () => calls.toggleCamera(false)),
          ),
      ],
    ]);
  }

  List<Widget> _controls(CallState x, CallView? info, int rank) {
    final video = x.mode == 'video';
    return [
      flow([
        action(
          Icons.headset_mic_outlined,
          t('Thiết bị', 'Devices'),
          () => change(() => _devices = !_devices),
        ),
        action(
          Icons.person_add_alt,
          t('Thêm người', 'Add people'),
          () => act(() => _choose(x)),
        ),
        action(Icons.picture_in_picture_alt, t('Thu nhỏ', 'Minimize'), () {
          if (!_isSame(x)) return;
          calls.stage.minimize(true);
          go('S08', x.room);
        }),
        if (!x.group) ...[
          if (video)
            action(
              Icons.call_outlined,
              t('Về thoại', 'Audio only'),
              () => _command(x, () => calls.video('audio')),
            )
          else if (x.requester == null)
            action(
              Icons.video_call_outlined,
              t('Xin chuyển video', 'Request video'),
              () => _command(x, () => calls.video('requestVideo')),
            )
          else if (x.requester == _self)
            hint(t('Đang chờ đồng ý video.', 'Waiting for video consent.'))
          else if (_self != null) ...[
            action(
              Icons.check,
              t('Đồng ý video', 'Accept video'),
              () => _command(x, () => calls.video('acceptVideo')),
            ),
            action(
              Icons.close,
              t('Từ chối video', 'Decline video'),
              () => _command(x, () => calls.video('rejectVideo')),
            ),
          ],
        ] else if (rank >= 2) ...[
          action(
            Icons.switch_video_outlined,
            video
                ? t('Về thoại', 'Audio only')
                : t('Chuyển video', 'Switch to video'),
            !video && x.participants.length > 10
                ? null
                : () => _command(
                    x,
                    () => rooms.changeMode(video ? 'audio' : 'video'),
                  ),
          ),
          action(
            Icons.call_end,
            t('Kết thúc cho tất cả', 'End for all'),
            () => ask(
              t('Kết thúc cuộc gọi cho cả nhóm?', 'End the call for everyone?'),
              () => _command(x, () => rooms.manage('end')),
            ),
            danger: true,
          ),
        ],
      ]),
      if (_devices) ..._settings(x, info),
      if (_shared case final list?) ...[
        if (list.isEmpty)
          hint(t('Không có nhóm chung phù hợp.', 'No eligible shared group.')),
        for (final g in list)
          row(Icons.groups_outlined, g.name, '', () => change(() => _team = g)),
      ],
      if (_team case final g?) _picker(g, x),
      if (!demo && rooms.requested)
        box([
          heading(t('Có yêu cầu bật mic', 'Request to unmute')),
          flow([
            action(
              Icons.check,
              t('Đồng ý', 'Accept'),
              () => _command(x, () => rooms.replyMic(true)),
            ),
            action(
              Icons.close,
              t('Từ chối', 'Decline'),
              () => act(() async {
                if (_isSame(x)) await rooms.replyMic(false);
              }),
            ),
          ]),
        ]),
    ];
  }

  List<Widget> _active(CallState x) {
    final info = demo ? _samples.callView : bridge?.state(session, x);
    final mine = x.participants
        .where((p) => p.id == (demo ? 'self' : _self))
        .firstOrNull;
    final rank =
        mine != null &&
            info != null &&
            info.self == mine.id &&
            info.starter != null
        ? _rank(mine, info)
        : 0;
    final lost = x.phase == 'reconnecting' || !demo && calls.reconnecting;
    final count = x.group
        ? ' · ${x.participants.length}/${x.mode == 'video' ? 10 : 20}'
        : '';
    final elapsed = demo ? 95 : calls.duration.inSeconds;
    return [
      heading(
        '${_phase(lost ? 'reconnecting' : x.phase)} · ${_elapsed(elapsed)}$count',
      ),
      if (lost)
        hint(
          t(
            'Thử kết nối lại trong tối đa 30 giây.',
            'Reconnecting for up to 30 seconds.',
          ),
        )
      else ...[
        if (x.phase != 'ringing' && (demo || calls.stage.controls))
          _primaryControls(x, info),
        if (!demo && calls.stage.weak)
          hint(t('Kết nối yếu', 'Weak connection')),
        if (x.mode == 'video')
          hint(
            t('Video thích ứng · tối đa 720p', 'Adaptive video · up to 720p'),
          ),
        if (x.group) ..._grid(x, info, rank) else _direct(x, info),
        if (x.phase != 'ringing') ...[
          if (demo || calls.stage.controls)
            ..._controls(x, info, rank)
          else
            action(
              Icons.tune,
              t('Hiện điều khiển', 'Show controls'),
              () => change(() => calls.stage.tap()),
            ),
        ],
      ],
    ];
  }

  @override
  List<Widget> contents() {
    if (demo) return _active(_samples.call(group));
    final x = calls.current,
        ring = calls.prompt(room),
        offer = rooms.offer(room);
    if (ring != null || offer != null && offer.call != x?.call)
      return [_incoming(ring, offer, x), if (x != null) ..._active(x)];
    if (x != null) return _active(x);
    if (_knownCall)
      return [
        hint(
          t(
            'Cuộc gọi đã kết thúc hoặc lời mời không còn hiệu lực.',
            'The call ended or the invitation is no longer active.',
          ),
        ),
        action(
          Icons.history,
          t('Lịch sử cuộc gọi', 'Call history'),
          () => go('S15', ''),
        ),
      ];
    if (_name == null)
      return [
        if (!busy)
          hint(t('Chưa có cuộc gọi được phép.', 'No authorized call.')),
      ];
    final available = calls.port.protectedMedia;
    return [
      box([
        const Icon(Icons.account_circle_outlined, size: 72),
        Center(child: heading(_name!)),
        if (group)
          hint(
            t(
              'Tối đa 20 người thoại hoặc 10 người video, kể cả bạn.',
              'Up to 20 on audio or 10 on video, including you.',
            ),
          ),
        if (!available)
          hint(
            t(
              'Chưa xác minh được kênh gọi bảo vệ.',
              'Protected calling is not available.',
            ),
          ),
        flow([
          action(
            Icons.call_outlined,
            t('Gọi thoại', 'Audio call'),
            available ? () => act(() => _start('audio')) : null,
            main: true,
          ),
          action(
            Icons.videocam_outlined,
            t('Gọi video', 'Video call'),
            available ? () => act(() => _start('video')) : null,
          ),
        ]),
      ]),
      if (_team case final g?)
        _picker(g, null)
      else if (group)
        hint(
          t(
            'Không có danh sách để chọn. Mở phòng sẽ không đổ chuông cho ai.',
            'No roster available. Starting a room will not ring anyone.',
          ),
        ),
    ];
  }
}
