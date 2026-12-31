import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../chat/coordinator.dart';
import '../inbox/controller.dart';
import '../messages/controller.dart' as msg;
import '../sync/cursor.dart' as sy;
import '../retention/controller.dart';
import '../profile/controller.dart';
import '../identity/controller.dart' as auth;
import '../devices/controller.dart' as dev;
import '../alerts/controller.dart';
import 'app.dart' show Artwork, FeatureBuilder;
import 'ports.dart';
import 'lifecycle.dart';
import 'labels.dart';
import 'brand.dart';
import 'native.dart' if (dart.library.js_interop) 'web.dart' as host;
part 'thread.dart';
part 'composer.dart';
part 'search.dart';
part 'preferences.dart';

class Home extends StatefulWidget {
  final Copy t;
  final Boot? boot;
  final PrivatePorts? ports;
  final Timeline? view;
  final FeatureBuilder feature;
  final Lifecycle life;
  final Artwork? art;
  final String wallpaper;
  final ValueChanged<Appearance> settings;
  final void Function(String, Object?) event;
  final bool Function() readable;
  const Home({
    super.key,
    required this.t,
    required this.boot,
    required this.ports,
    required this.view,
    required this.feature,
    required this.life,
    required this.art,
    required this.wallpaper,
    required this.settings,
    required this.event,
    required this.readable,
  });
  @override
  HomeState createState() => HomeState();
}

class HomeState extends State<Home> {
  Copy get t => widget.t;
  bool get demo => widget.art != null;
  bool get live => mounted && widget.readable();
  ColorScheme get colors => Theme.of(context).colorScheme;
  PrivatePorts get api => widget.ports!;
  Coordinator get chat => widget.boot!.client.base.chat;
  final text = TextEditingController(), query = TextEditingController();
  final editor = FocusNode(), searchNode = FocusNode();
  final scroll = ScrollController(), list = ScrollController();
  final keys = <String, GlobalKey>{};
  final selected = <String, int>{};
  final rowsSelected = <String>{};
  final anchors = <String, double>{};
  String room = '', panel = '', panelId = '', filter = '', sender = '';
  int tab = 2, turn = 0, searchRun = 0, draftRev = 0;
  bool info = false,
      busy = false,
      wide = false,
      looking = false,
      local = false,
      recording = false;
  String? problem,
      highlight,
      returnTo,
      quote,
      quotedText,
      editing,
      failedBody;
  msg.SendSlot? failed;
  Timer? glow, draftTimer;
  List<sy.Hit>? hits;
  DateTime? day;
  double? prior;
  String? previousRoom;
  int voiceRun = 0;
  bool draftInFlight = false, dirty = false;
  String original = '';
  List<RowView> get rows =>
      widget.art?.chats(t.vi) ??
      [
        for (final row in chat.inbox.rows)
          if (api.room(row.id) case final p?) p,
      ];
  RowView? get active =>
      demo ? rows.where((r) => r.id == room).firstOrNull : api.room(room);
  List<LineView> get lines =>
      widget.art?.messages(room, t.vi) ?? widget.view!.forRoom(room);
  LineView? line(String? id) =>
      id == null ? null : lines.where((m) => m.id == id).firstOrNull;
  void redraw() {
    if (live) setState(() {});
  }

  void issue([String? message]) {
    if (live) {
      problem = message ?? t.unavailable;
      redraw();
    }
  }

  bool valid(int n) => live && n == turn;
  @override
  void initState() {
    super.initState();
    HardwareKeyboard.instance.addHandler(handleKey);
    if (demo) {
      final s = widget.art!.screen;
      tab = s == 'S06'
          ? 0
          : s == 'S15'
          ? 1
          : {'S18', 'S19', 'S20'}.contains(s)
          ? 3
          : 2;
      if ({'S08', 'S09', 'S11', 'S12', 'S14', 'S16', 'S17'}.contains(s))
        room = s == 'S14' || s == 'S17' ? 'plate1' : 'plate0';
      if ({
        'S11',
        'S12',
        'S13',
        'S14',
        'S16',
        'S17',
        'S18',
        'S19',
        'S20',
      }.contains(s)) {
        panel = s;
        panelId = room;
      }
      if (const bool.fromEnvironment('INTERNAL_REVIEW') &&
          s == 'S20' &&
          widget.life.web &&
          Uri.base.queryParameters['section'] == 'idle') {
        panelId = 'idle';
      }
      if (s == 'S10') panel = s;
      if (s == 'S09')
        text.text = t('Hẹn nhau lúc mấy giờ?', 'What time shall we meet?');
    } else {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (live) offerContacts();
      });
    }
    text.addListener(redraw);
  }

  Future<void> offerContacts() async {
    try {
      final o = await api.preferences();
      if (!live ||
          !chat.contacts.prompt(asked: o.asked, restarted: o.restarted))
        return;
      final v = await ask(t('Đồng bộ danh bạ?', 'Sync contacts?'), {
        'yes': t('Cho phép', 'Allow'),
        'no': t('Không đồng bộ', 'Don’t sync'),
      });
      if (live && v != null && !await api.syncContacts(v == 'yes')) issue();
    } catch (_) {
      issue();
    }
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(handleKey);
    turn++;
    voiceRun++;
    glow?.cancel();
    draftTimer?.cancel();
    text.dispose();
    query.dispose();
    editor.dispose();
    searchNode.dispose();
    scroll.dispose();
    list.dispose();
    keys.clear();
    selected.clear();
    rowsSelected.clear();
    anchors.clear();
    super.dispose();
  }

  Future<void> work(
    Future<bool> Function() job, {
    bool allowDemo = false,
  }) async {
    if (!live || busy) return;
    if (demo && !allowDemo) {
      issue(t.sample);
      return;
    }
    final n = turn;
    busy = true;
    problem = null;
    redraw();
    try {
      final done = await job().timeout(const Duration(seconds: 18));
      if (valid(n) && !done) issue();
    } catch (_) {
      if (valid(n)) issue();
    } finally {
      if (valid(n)) {
        busy = false;
        redraw();
      }
    }
  }

  Future<String?> ask(
    String title,
    Map<String, String> choices, {
    String? note,
    bool danger = false,
  }) async {
    if (!live) return null;
    final n = turn;
    final answer = await showModalBottomSheet<String>(
      context: context,
      useSafeArea: true,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (ctx) => ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(ctx).height * .78,
        ),
        child: ListView(
          shrinkWrap: true,
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 24),
          children: [
            Text(title, style: Theme.of(ctx).textTheme.titleLarge),
            if (note != null)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 10),
                child: Text(note),
              ),
            for (final o in choices.entries)
              ListTile(
                title: Text(
                  o.value,
                  style: TextStyle(
                    color:
                        danger ||
                            {
                              'delete',
                              'clear',
                              'block',
                              'revoke',
                            }.contains(o.key)
                        ? Theme.of(ctx).colorScheme.error
                        : null,
                  ),
                ),
                onTap: () => Navigator.pop(ctx, o.key),
              ),
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(t.cancel),
            ),
          ],
        ),
      ),
    );
    return valid(n) ? answer : null;
  }

  Future<String?> input(
    String label, {
    String initial = '',
    bool numeric = false,
    bool multi = false,
  }) async {
    if (!live) return null;
    final n = turn;
    var value = initial;
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: Text(label),
        content: TextFormField(
          initialValue: initial,
          autofocus: true,
          maxLines: multi ? 5 : 1,
          enableSuggestions: false,
          autocorrect: false,
          keyboardType: numeric ? TextInputType.number : null,
          onChanged: (v) => value = v,
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: Text(t.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, value.trim()),
            child: Text(t.confirm),
          ),
        ],
      ),
    );
    return valid(n) ? res : null;
  }

  bool handleKey(KeyEvent e) {
    if (!live || ModalRoute.of(context)?.isCurrent != true) return false;
    final edit = FocusManager.instance.primaryFocus?.context
        ?.findAncestorWidgetOfExactType<EditableText>();
    final k = commandFor(
      e,
      platform: widget.life.platform,
      editing: edit != null || editor.hasFocus || searchNode.hasFocus,
      composer: editor.hasFocus,
      composing: !(edit?.controller.value.composing ?? text.value.composing)
          .isCollapsed,
      empty: text.text.isEmpty,
      selected: selected.isNotEmpty,
    );
    if (k == null) return false;
    switch (k) {
      case 'back':
        back();
      case 'lock':
        lock();
      case 'send':
        send();
      case 'paste':
        paste();
      case 'edit':
        final item = lines
            .where((m) => m.mine && tools(m).contains(msg.Tool.edit))
            .lastOrNull;
        if (item == null) return false;
        editLine(item);
      case 'search':
        search(room.isNotEmpty);
      case 'new':
        switchTab(0);
      case 'group':
        go('S13', '');
      case 'copy':
        copySelection();
    }
    return true;
  }

  void lock() => widget.event('lock', null);
  void resetPanel() {
    panel = '';
    panelId = '';
    info = false;
    query.clear();
    hits = null;
    day = null;
    filter = '';
    sender = '';
    searchRun++;
    looking = false;
    problem = null;
  }

  void back() {
    if (!live) return;
    FocusManager.instance.primaryFocus?.unfocus();
    if (panel.isNotEmpty || info) {
      resetPanel();
    } else if (selected.isNotEmpty || rowsSelected.isNotEmpty) {
      selected.clear();
      rowsSelected.clear();
    } else if (editing != null || quote != null) {
      resetEdit();
    } else if (room.isNotEmpty) {
      leaveRoom();
    } else if (tab != 2) {
      switchTab(2);
    }
    redraw();
  }

  void leaveRoom() {
    if (scroll.hasClients) anchors[room] = scroll.offset;
    draftTimer?.cancel();
    if (!demo && room.isNotEmpty) {
      saveDraft();
      chat.messages.voice.cancel();
    }
    ++turn;
    ++voiceRun;
    recording = false;
    busy = false;
    draftRev = 0;
    draftInFlight = false;
    dirty = false;
    original = '';
    room = '';
    text.clear();
    selected.clear();
    keys.clear();
    highlight = null;
    quote = null;
    quotedText = null;
    editing = null;
    failed = null;
    failedBody = null;
    resetPanel();
  }

  void switchTab(int n) {
    if (!live) return;
    if (n != tab) {
      leaveRoom();
      rowsSelected.clear();
      prior = null;
      previousRoom = null;
      tab = n;
    } else {
      resetPanel();
    }
    redraw();
  }

  Future<void> open(String id, {bool fromSearch = false}) async {
    if (!live || id.isEmpty) return;
    if (!fromSearch) {
      prior = null;
      previousRoom = null;
    }
    if (room == id) {
      resetPanel();
      redraw();
      return;
    }
    leaveRoom();
    tab = 2;
    room = id;
    rowsSelected.clear();
    final n = turn;
    redraw();
    if (!demo) {
      var waiting = true;
      try {
        await work(() async {
          final owner = chat, source = api;
          final epoch = owner.session.epoch;
          final bound = owner.session.gate.bindProjection();
          final gen = owner.history.rights.generation;
          bool here() => waiting && valid(n) && !demo && room == id && identical(owner, chat) &&
              identical(source, api) && epoch == owner.session.epoch;
          bool current() => here() && bound(gen) && owner.history.rights.generation == gen && here();
          if (!current() || !await owner.openRoom(id) || !current()) return false;
          final d = await source.draft(id);
          if (!current() || d.revision < 0) return false;
          if (dirty || failed != null || editing != null) return true;
          // A draft does not carry the original message's operation ID.
          draftRev = d.revision;
          text.text = d.body;
          return current();
        });
      } finally {
        waiting = false;
      }
    }
    if (valid(n))
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (valid(n) && scroll.hasClients)
          scroll.jumpTo(
            (anchors[id] ?? 0).clamp(0.0, scroll.position.maxScrollExtent),
          );
      });
  }

  void go(String screen, String id) {
    if (!live) return;
    if (screen == 'S08') {
      open(id);
      return;
    }
    if (screen == 'S07') {
      switchTab(2);
      return;
    }
    if (screen == 'S10') {
      search(id.isNotEmpty);
      return;
    }
    resetPanel();
    panel = screen;
    panelId = id;
    redraw();
  }

  Widget feature(String screen, String id) =>
      widget.feature(screen, t.vi, id, widget.boot?.client, demo, go, back);
  Widget icon(String label, IconData symbol, VoidCallback? press) =>
      IconButton(tooltip: label, onPressed: press, icon: Icon(symbol));
  Widget avatar(RowView r, {double radius = 26}) => CircleAvatar(
    radius: radius,
    backgroundColor: colors.secondaryContainer,
    foregroundColor: colors.primary,
    child: r.kind == 'saved'
        ? const Icon(Icons.bookmark_outline)
        : r.kind == 'group'
        ? const Icon(Icons.groups_outlined)
        : Text(
            r.title.trim().isEmpty
                ? '·'
                : r.title.trim().characters.first.toUpperCase(),
            style: TextStyle(
              fontSize: radius * .8,
              fontWeight: FontWeight.bold,
            ),
          ),
  );
  Widget empty(
    String title,
    IconData icon, {
    String? action,
    VoidCallback? onTap,
  }) => Center(
    child: SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 44, color: colors.primary),
          const SizedBox(height: 14),
          Text(
            title,
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (action != null) TextButton(onPressed: onTap, child: Text(action)),
        ],
      ),
    ),
  );
  String clock(DateTime? date) => date == null
      ? ''
      : MaterialLocalizations.of(context).formatTimeOfDay(
          TimeOfDay.fromDateTime(date.toLocal()),
          alwaysUse24HourFormat: true,
        );
  Future<void> rowMenu(RowView r, Entry entry) async {
    if (demo) {
      issue(t.sample);
      return;
    }
    final origin = chat.inbox.rows
        .where((e) => e.id == r.id && e.revision == r.revision)
        .firstOrNull;
    if (origin == null) {
      issue(t.denied);
      return;
    }
    final n = turn;
    final actions = chat.inbox.actionsFor(entry, origin);
    String? note;
    if (entry == Entry.hold || entry == Entry.context) {
      try {
        if (await chat.inbox.preview(r.id) && valid(n)) {
          note = chat.inbox.currentPreview
              .map(api.peek)
              .whereType<String>()
              .take(4)
              .join('\n');
        }
      } catch (_) {
        issue();
        return;
      }
      if (!valid(n)) return;
    }
    final picked = actions.length == 1
        ? actions.first.name
        : await ask(r.title, {
            for (final a in actions) a.name: t.action(a.name),
          }, note: note);
    if (!valid(n)) return;
    chat.inbox.closePreview();
    if (picked == null) return;
    if (picked == 'select') {
      rowsSelected.add(r.id);
      redraw();
      return;
    }
    if (picked == 'clear' || picked == 'delete') {
      await clearRows([r], picked);
      return;
    }
    if (picked == 'block') {
      if (await ask(r.title, {'block': t.action('block')}) != null && valid(n))
        await work(() => api.setBlock(r.id, true));
      return;
    }
    await work(
      () async =>
          await chat.inbox.flag(
            origin,
            entry,
            RowAction.values.byName(picked),
            api.operation(),
          ) &&
          valid(n) &&
          await chat.inbox.loadInbox(),
    );
  }

  Future<void> clearRows(List<RowView> chosen, String op) async {
    if (chosen.isEmpty) return;
    final which = await visibility(
      t.action(op),
      chosen.every((e) => e.kind == 'direct'),
    );
    if (which == null || !live) return;
    final n = turn;
    await work(() async {
      for (final r in chosen) {
        if (!valid(n) ||
            !await chat.retention.clearHistory(
              r.id,
              which,
              op == 'delete',
              r.revision,
              api.operation(),
              confirmed: true,
            ))
          return false;
      }
      if (!valid(n)) return false;
      rowsSelected.clear();
      final result = await chat.refreshAfterRemoval(true);
      if (valid(n) && chosen.any((r) => r.id == room)) leaveRoom();
      redraw();
      return result;
    });
  }

  Future<bool?> visibility(String title, bool both) async {
    final choice = await ask(title, {
      'self': t('Chỉ mình tôi', 'Only me'),
      if (both) 'all': t('Cả hai người', 'Both people'),
    }, danger: true);
    return choice == null ? null : choice == 'all';
  }

  Widget rowCard(RowView r) {
    final chosen = rowsSelected.contains(r.id);
    return GestureDetector(
      onSecondaryTap: () => rowMenu(r, Entry.context),
      onHorizontalDragEnd: (d) {
        if ((d.primaryVelocity ?? 0).abs() > 180)
          rowMenu(
            r,
            d.primaryVelocity! < 0 ? Entry.swipeLeft : Entry.swipeRight,
          );
      },
      child: Material(
        color: room == r.id || chosen
            ? colors.secondaryContainer
            : colors.surface,
        borderRadius: BorderRadius.circular(18),
        child: InkWell(
          borderRadius: BorderRadius.circular(18),
          onLongPress: () => rowMenu(r, Entry.hold),
          onTap: () {
            if (rowsSelected.isEmpty) {
              open(r.id);
            } else {
              if (!rowsSelected.remove(r.id)) rowsSelected.add(r.id);
              redraw();
            }
          },
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 76),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(10, 10, 0, 10),
              child: Row(
                children: [
                  if (chosen) const Icon(Icons.check_circle) else avatar(r),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                r.title,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 16,
                                ),
                              ),
                            ),
                            if (r.pinned) const Icon(Icons.push_pin, size: 15),
                            if (r.muted)
                              const Icon(Icons.volume_off_outlined, size: 15),
                            if (r.pinned || r.muted) const SizedBox(width: 4),
                            Text(
                              clock(r.time),
                              style: Theme.of(context).textTheme.labelSmall,
                            ),
                          ],
                        ),
                        const SizedBox(height: 5),
                        Row(
                          children: [
                            if (r.state.isNotEmpty) ...[
                              status(r.state),
                              const SizedBox(width: 4),
                            ],
                            Expanded(
                              child: Text(
                                r.subtitle,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  color: colors.onSurfaceVariant,
                                ),
                              ),
                            ),
                            if (r.badge > 0) Badge(label: Text('${r.badge}')),
                          ],
                        ),
                      ],
                    ),
                  ),
                  icon(
                    t('Thao tác', 'Actions'),
                    Icons.more_horiz,
                    () => rowMenu(r, Entry.key),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget inbox() {
    final all = rows;
    final more = !demo && chat.inbox.nextCursor != null;
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 10, 8, 6),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  rowsSelected.isEmpty ? t.tabs[2] : '${rowsSelected.length}',
                  style: Theme.of(context).textTheme.headlineMedium
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
              ),
              if (rowsSelected.isEmpty) ...[
                icon(t.lock, Icons.lock_outline_rounded, lock),
                icon(
                  t('Tin nhắn mới', 'New chat'),
                  Icons.edit_square,
                  () => switchTab(0),
                ),
                icon(
                  t('Tạo nhóm', 'New group'),
                  Icons.group_add_outlined,
                  () => go('S13', ''),
                ),
              ] else ...[
                icon(
                  t.action('clear'),
                  Icons.cleaning_services_outlined,
                  () => clearRows(
                    all.where((r) => rowsSelected.contains(r.id)).toList(),
                    'clear',
                  ),
                ),
                icon(
                  t.action('delete'),
                  Icons.delete_outline,
                  () => clearRows(
                    all.where((r) => rowsSelected.contains(r.id)).toList(),
                    'delete',
                  ),
                ),
                icon(t.cancel, Icons.close, back),
              ],
            ],
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 0, 14, 12),
          child: Material(
            color: colors.onSurfaceVariant.withValues(alpha: .08),
            borderRadius: BorderRadius.circular(22),
            child: ListTile(
              shape: const StadiumBorder(),
              minTileHeight: 48,
              leading: const Icon(Icons.search),
              title: Text(t.search),
              onTap: () => search(false),
            ),
          ),
        ),
        Expanded(
          child: all.isEmpty
              ? empty(
                  t('Chưa có cuộc trò chuyện', 'No chats yet'),
                  Icons.forum_outlined,
                  action: t('Bắt đầu nhắn tin', 'Start chatting'),
                  onTap: () => switchTab(0),
                )
              : RefreshIndicator(
                  onRefresh: () => work(() => chat.inbox.loadInbox()),
                  child: ListView.builder(
                    controller: list,
                    padding: const EdgeInsets.symmetric(horizontal: 6),
                    itemCount: all.length + (more ? 1 : 0),
                    itemBuilder: (_, i) => i < all.length
                        ? rowCard(all[i])
                        : TextButton(
                            onPressed: () => work(
                              () => chat.inbox.loadInbox(
                                cursor: chat.inbox.nextCursor,
                              ),
                            ),
                            child: Text(t('Xem thêm', 'More')),
                          ),
                  ),
                ),
        ),
      ],
    );
  }

  Widget get root => switch (tab) {
    0 => feature('S06', ''),
    1 => feature('S15', ''),
    3 => preferences(),
    _ => inbox(),
  };
  Widget get detail => panel == 'S10'
      ? searchPanel()
      : panel == 'S18' || panel == 'S19' || panel == 'S20'
      ? preferencesDetail()
      : panel.isNotEmpty
      ? feature(panel, panelId)
      : room.isNotEmpty
      ? thread()
      : switch (tab) {
          0 => empty(
            t('Chọn một liên hệ', 'Choose a contact'),
            Icons.people_outline,
          ),
          1 => empty(
            t('Chọn một cuộc gọi', 'Choose a call'),
            Icons.call_outlined,
          ),
          3 => empty(
            t('Chọn mục cài đặt', 'Choose a setting'),
            Icons.settings_outlined,
          ),
          _ => empty(
            t('Chọn một cuộc trò chuyện', 'Choose a chat'),
            Icons.chat_bubble_outline,
          ),
        };
  @override
  Widget build(BuildContext context) {
    if (!live) return const SizedBox.shrink();
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (done, result) {
        if (!done) back();
      },
      child: LayoutBuilder(
        builder: (context, b) {
          final width = b.maxWidth,
              scale = MediaQuery.textScalerOf(context).scale(16) / 16;
          wide = width >= 760 && width >= 680 * scale && b.maxHeight >= 360;
          final three =
              wide &&
              info &&
              panel.isEmpty &&
              width >= 1110 &&
              width >= 1020 * scale;
          final showing = panel.isNotEmpty || room.isNotEmpty;
          final nav = Dock(
            t.tabs,
            tab,
            rows.fold(0, (v, r) => v + r.badge),
            switchTab,
            rail: wide,
          );
          final canvas = Row(
            children: [
              if (wide) ...[
                SizedBox(
                  width: 76,
                  child: Column(
                    children: [
                      const SizedBox(height: 16),
                      const Emblem(size: 40),
                      Expanded(
                        child: Center(
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxHeight: 272),
                            child: nav,
                          ),
                        ),
                      ),
                      icon(t.lock, Icons.lock_outline, lock),
                      const SizedBox(height: 10),
                    ],
                  ),
                ),
                const VerticalDivider(width: 1),
              ],
              if (wide || !showing)
                SizedBox(
                  width: wide ? (width * .31).clamp(296.0, 384.0) : width,
                  child: root,
                ),
              if (wide) const VerticalDivider(width: 1),
              if (wide || showing)
                Expanded(child: info && !three ? infoPanel() : detail),
              if (three) ...[
                const VerticalDivider(width: 1),
                SizedBox(width: 300, child: infoPanel()),
              ],
            ],
          );
          return Column(
            children: [
              if (busy) const LinearProgressIndicator(minHeight: 2),
              if (problem != null)
                Material(
                  color: colors.errorContainer,
                  child: Row(
                    children: [
                      Expanded(
                        child: Padding(
                          padding: const EdgeInsets.only(left: 16),
                          child: Semantics(
                            liveRegion: true,
                            child: Text(
                              problem!,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                        ),
                      ),
                      icon(
                        t.retry,
                        Icons.refresh,
                        () => work(() => chat.start()),
                      ),
                      icon(t.close, Icons.close, () {
                        problem = null;
                        redraw();
                      }),
                    ],
                  ),
                ),
              Expanded(child: canvas),
              if (!wide && !showing)
                Padding(
                  padding: const EdgeInsets.fromLTRB(12, 6, 12, 10),
                  child: SizedBox(height: 70, child: nav),
                ),
            ],
          );
        },
      ),
    );
  }
}
