part of 'home.dart';

final class _ExcerptDialog extends StatefulWidget {
  const _ExcerptDialog(this.t, this.source);
  final Copy t;
  final String source;

  @override
  State<_ExcerptDialog> createState() => _ExcerptDialogState();
}

final class _ExcerptDialogState extends State<_ExcerptDialog> {
  final _focus = FocusNode();
  late final _text = TextEditingController(text: widget.source)
    ..addListener(_remember);
  TextSelection _selection = const TextSelection.collapsed(offset: 0);
  String? _error;
  Copy get t => widget.t;

  @override
  void dispose() {
    _text.dispose();
    _focus.dispose();
    super.dispose();
  }

  // Moving keyboard focus to Confirm can clear the field's selection.
  void _remember() {
    final next = _text.selection;
    if (!next.isValid || next == _selection) return;
    if (!_focus.hasFocus && next.isCollapsed) return;
    final refresh = next.isCollapsed != _selection.isCollapsed || _error != null;
    _selection = next;
    if (refresh) setState(() => _error = null);
  }

  Set<int> _boundaries(String text) {
    final edges = <int>{0};
    var offset = 0;
    for (final cluster in text.characters) {
      offset += cluster.length;
      edges.add(offset);
    }
    return edges;
  }

  // The retained text and the selected range must both line up with
  // whole characters in the same occurrence of the original message.
  bool _matchesSource(String text, int start, int end) {
    if (text == widget.source) return true;
    if (text.isEmpty) return false;
    final edges = _boundaries(widget.source);
    var at = widget.source.indexOf(text);
    while (at >= 0) {
      if (edges.contains(at) &&
          edges.contains(at + text.length) &&
          edges.contains(at + start) &&
          edges.contains(at + end)) {
        return true;
      }
      at = widget.source.indexOf(text, at + 1);
    }
    return false;
  }

  void _reject(String message) {
    setState(() => _error = message);
    _focus.requestFocus();
  }

  void _confirm() {
    if (ModalRoute.of(context)?.isCurrent != true) return;
    final value = _text.value;
    if (!value.composing.isCollapsed) {
      _reject(
        t('Hoàn tất nhập chữ trước khi trích.', 'Finish typing before quoting.'),
      );
      return;
    }
    final text = value.text;
    final selection = _focus.hasFocus && value.selection.isValid
        ? value.selection
        : _selection;
    final from = selection.isCollapsed ? 0 : selection.start;
    final to = selection.isCollapsed ? text.length : selection.end;
    final edges = _boundaries(text);
    final whole = t('Hãy chọn trọn ký tự.', 'Select whole characters.');
    if (!edges.contains(from) || !edges.contains(to)) {
      _reject(whole);
      return;
    }
    final excerpt = text.substring(from, to);
    // A blank selection is invalid. Otherwise retain the exact range,
    // including spaces, indentation and line breaks chosen by the user.
    if (excerpt.trim().isEmpty) {
      _reject(t('Hãy chọn đoạn có nội dung.', 'Select some text to quote.'));
      return;
    }
    if (!_matchesSource(text, from, to)) {
      _reject(
        t(
          'Giữ nguyên một đoạn liền mạch trong tin gốc.',
          'Keep one continuous, unchanged part of the original message.',
        ),
      );
      return;
    }
    Navigator.pop(context, excerpt);
  }

  @override
  Widget build(BuildContext context) => Dialog(
    insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
    child: TextFieldTapRegion(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(18),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 14,
            children: [
              Semantics(
                namesRoute: true,
                header: true,
                child: Text(
                  t('Trích một đoạn', 'Quote part'),
                  style: Theme.of(context).textTheme.titleLarge,
                ),
              ),
              Text(
                t(
                  'Kéo để chọn hoặc giữ Shift và dùng phím mũi tên. Bạn cũng có thể xóa phần thừa ở hai đầu.',
                  'Drag or use Shift and the arrow keys to select text. You can also delete text from either end.',
                ),
              ),
              TextField(
                controller: _text,
                focusNode: _focus,
                autofocus: true,
                minLines: 1,
                maxLines: 5,
                keyboardType: TextInputType.multiline,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                decoration: InputDecoration(
                  labelText: t('Nội dung tin nhắn', 'Message text'),
                  errorText: _error,
                  errorMaxLines: 6,
                ),
              ),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: Text(t.cancel),
                  ),
                  FilledButton(
                    onPressed: _confirm,
                    child: Text(
                      _selection.isCollapsed
                          ? t('Trích văn bản', 'Quote text')
                          : t('Trích phần đã chọn', 'Quote selection'),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    ),
  );
}

extension ThreadPane on HomeState {
  Widget status(String s) {
    final caption = t.action(s == 'read' ? 'seen' : s);
    return Tooltip(
      message: caption,
      child: Icon(
        switch (s) {
          'sending' => Icons.schedule,
          'failed' => Icons.error_outline,
          'seen' || 'read' => Icons.done_all,
          'delivered' => Icons.done_all,
          _ => Icons.done,
        },
        size: 16,
        semanticLabel: caption,
      ),
    );
  }

  bool _isNotice(LineView m) =>
      m.kind.startsWith('group.') || m.kind == 'peer.restarted';

  List<msg.Tool> tools(LineView m) {
    final r = active;
    if (demo || r == null || m.removed || _isNotice(m) || !live) return [];
    final now = chat.history.rights.trustedNow();
    return chat.messages.menuFor(
      mine: m.mine,
      writable: r.canWrite,
      canPin: r.canPin,
      pinned: m.pinned,
      editable: m.editable && now != null && m.sent != null,
      hasText: m.body.isNotEmpty,
      sent: m.sent ?? DateTime.utc(2000),
      server: now ?? DateTime.utc(2000),
    );
  }

  void select(LineView m, {bool range = false}) {
    if (_isNotice(m)) return;
    if (range && selected.isNotEmpty) {
      final all = lines;
      final i = all.indexWhere((v) => v.id == selected.keys.last),
          j = all.indexWhere((v) => v.id == m.id);
      if (i >= 0 && j >= 0) {
        for (final v in all.getRange(i < j ? i : j, (i < j ? j : i) + 1)) {
          if (!v.removed && !_isNotice(v)) selected[v.id] = v.revision;
        }
      }
    } else if (selected.remove(m.id) == null) {
      selected[m.id] = m.revision;
    }
    redraw();
  }

  List<LineView> checked() {
    final visible = lines
        .where((m) =>
            !m.removed && !_isNotice(m) && m.revision == selected[m.id])
        .toList();
    if (visible.length != selected.length) {
      selected.clear();
      issue(t.denied);
      return [];
    }
    return visible;
  }

  void copySelection() {
    final body = checked()
        .map((m) => m.body)
        .where((s) => s.isNotEmpty)
        .join('\n');
    if (body.isNotEmpty && live && !demo)
      Clipboard.setData(ClipboardData(text: body));
  }

  Future<void> batch(String action) async {
    if (action == 'forward' || action == 'save') {
      await _pagedAction(action);
      return;
    }
    final n = turn;
    final source = room;
    if (!const {'copy', 'delete', 'forward', 'save'}.contains(action) ||
        !valid(n) || demo || active?.id != source) return;
    final messages = checked();
    if (messages.isEmpty) return;
    final frozen = Map<String, int>.unmodifiable(selected);
    final deleteKind = action == 'delete' ? active?.kind : null;
    final groupRights = Map<String, bool>.unmodifiable({
      if (deleteKind == 'group')
        for (final m in messages) m.id: m.canRemoveForAll,
    });
    final owner = chat;
    final epoch = owner.session.epoch;
    bool sameSession() =>
        valid(n) &&
        !demo &&
        identical(chat, owner) &&
        owner.session.epoch == epoch;
    bool sameSelection() =>
        selected.length == frozen.length &&
        frozen.entries.every((e) => selected[e.key] == e.value);
    bool current() =>
        sameSession() &&
        room == source &&
        active?.id == source &&
        sameSelection() &&
        (action != 'delete' || active?.kind == deleteKind) &&
        frozen.entries.every((e) {
          final m = line(e.key);
          return m != null && !m.removed && !_isNotice(m) &&
              m.revision == e.value &&
              (deleteKind != 'group' ||
                  m.canRemoveForAll == groupRights[e.key]);
        });
    if (!current()) return;
    if (action == 'copy') {
      copySelection();
      return;
    }
    bool both = false;
    if (action == 'delete') {
      if (deleteKind == 'group') {
        final allowAll = frozen.keys.every((id) => groupRights[id] == true);
        final value = await ask(t.action(action), {
          'self': t('Xóa cho tôi', 'Delete for me'),
          if (allowAll) 'all': t('Xóa cho mọi người', 'Delete for everyone'),
        });
        if (!current() ||
            (value != 'self' && !(value == 'all' && allowAll))) return;
        both = value == 'all';
      } else {
        final value = await visibility(
          t.action(action),
          active?.kind == 'direct',
        );
        if (value == null || !current()) return;
        both = value;
      }
    }
    if (!current()) return;
    final ids = frozen;
    await work(() async {
      if (!current()) return false;
      final ok = action == 'delete' && ids.length == 1
          ? await chat.retention.removeMessage(
              source,
              ids.keys.first,
              both,
              ids.values.first,
              api.operation(),
            )
          : await api.applySelection(
              source,
              ids,
              action,
              dest: null,
              showAuthor: false,
              both: both,
            );
      if (!sameSession() || !ok) return false;
      if (room == source && sameSelection()) selected.clear();
      if (action == 'delete') return chat.refreshAfterRemoval(true);
      return true;
    });
  }

  void replyTo(LineView m, {String? excerpt}) {
    if (!tools(m).contains(msg.Tool.reply)) return;
    resetEdit();
    quote = m.id;
    quotedText = excerpt ?? (m.body.isEmpty ? t.action(m.kind) : m.body);
    editor.requestFocus();
    redraw();
  }

  void editLine(LineView m) {
    if (!tools(m).contains(msg.Tool.edit)) return;
    resetEdit();
    original = text.text;
    editing = m.id;
    text.text = m.body;
    editor.requestFocus();
    redraw();
  }

  Future<void> react(LineView m, String emoji) async {
    if (!tools(m).contains(msg.Tool.reaction) ||
        line(m.id)?.revision != m.revision)
      return;
    await work(
      () async =>
          await chat.messages.interact(
            room,
            m.id,
            m.revision,
            api.operation(),
            'react',
            emoji: emoji,
          ) &&
          live &&
          await chat.start(),
    );
  }

  bool _allowsLine(LineView m, String source, int n, String action) {
    if (!valid(n) || demo || room != source || active?.id != source)
      return false;
    final current = line(m.id);
    return current != null &&
        !current.removed &&
        current.revision == m.revision &&
        tools(current).any((tool) => tool.name == action);
  }

  Future<void> _lineDetails(LineView m, String source, int n) async {
    bool allowed() => _allowsLine(m, source, n, 'details');
    if (!allowed()) return;
    try {
      final info = await api.details(source, m.id);
      if (!allowed()) return;
      await ask(
        t.action('details'),
        {},
        note: info.isEmpty ? t.empty : info.join('\n'),
      );
    } catch (_) {
      if (allowed()) issue();
    }
  }

  Future<String?> _quoteInput(String source) async {
    if (!live) return null;
    final n = turn, copy = t;
    final answer = await showDialog<String>(
      context: context,
      builder: (_) => _ExcerptDialog(copy, source),
    );
    return valid(n) ? answer : null;
  }

  Future<String?> _pickReaction(LineView m, String source, int n) async {
    bool current() =>
        valid(n) &&
        room == source &&
        line(m.id)?.revision == m.revision;
    if (!current()) return null;

    final copy = t;
    var expanded = false;
    final answer = await showModalBottomSheet<String>(
      context: context,
      useSafeArea: true,
      isScrollControlled: true,
      showDragHandle: true,
      requestFocus: true,
      constraints: BoxConstraints(
        maxWidth: 448,
        maxHeight: MediaQuery.sizeOf(context).height * .78,
      ),
      builder: (_) => StatefulBuilder(
        builder: (ctx, update) {
          if (expanded) return Compose(this)._emojiSheet(ctx, copy);

          bool onTop() => ctx.mounted && ModalRoute.of(ctx)?.isCurrent == true;
          void choose(String? value) {
            if (onTop()) Navigator.pop(ctx, value);
          }

          void more() {
            if (!onTop()) return;
            if (!current()) {
              choose(null);
              return;
            }
            update(() => expanded = true);
          }

          return _reactionButtons(ctx, copy, choose, more);
        },
      ),
    );
    return answer != null && current() ? answer : null;
  }

  Widget _reactionButtons(
    BuildContext ctx,
    Copy copy,
    ValueChanged<String?> choose,
    VoidCallback more,
  ) {
    final theme = Theme.of(ctx);
    final style = IconButton.styleFrom(
      backgroundColor: theme.colorScheme.surfaceContainerHigh,
    );
    final quick = {
      '❤️': copy('Trái tim đỏ', 'Red heart'),
      '👍': copy('Đồng ý', 'Thumbs up'),
      '👏': copy('Vỗ tay', 'Clapping hands'),
      '😄': copy('Cười tươi', 'Grinning face'),
      '😮': copy('Ngạc nhiên', 'Surprised'),
      '😢': copy('Buồn', 'Sad'),
    };
    return SafeArea(
      top: false,
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(12, 0, 12, 16),
        child: FocusTraversalGroup(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Semantics(
                    header: true,
                    child: Text(
                      copy.action('reaction'),
                      style: theme.textTheme.titleLarge,
                    ),
                  ),
                  TextButton(
                    onPressed: () => choose(null),
                    child: Text(copy.cancel),
                  ),
                ],
              ),
              Wrap(
                alignment: WrapAlignment.center,
                spacing: 4,
                runSpacing: 4,
                children: [
                  for (final entry in quick.entries)
                    SizedBox.square(
                      dimension: 48,
                      child: IconButton(
                        autofocus: entry.key == '❤️',
                        tooltip: entry.value,
                        padding: const EdgeInsets.all(4),
                        style: style,
                        onPressed: () => choose(entry.key),
                        icon: ExcludeSemantics(
                          child: FittedBox(
                            fit: BoxFit.scaleDown,
                            child: Text(
                              entry.key,
                              style: const TextStyle(fontSize: 26),
                            ),
                          ),
                        ),
                      ),
                    ),
                ],
              ),
              Wrap(
                alignment: WrapAlignment.center,
                spacing: 8,
                runSpacing: 4,
                children: [
                  FilledButton.tonalIcon(
                    onPressed: more,
                    icon: const Icon(Icons.add),
                    label: Text(copy('Thêm cảm xúc', 'More reactions')),
                  ),
                  OutlinedButton(
                    onPressed: () => choose('remove'),
                    child: Text(copy('Gỡ cảm xúc', 'Remove reaction')),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> menu(LineView m) async {
    final source = room;
    final options = tools(m);
    if (options.isEmpty) {
      if (demo) issue(t.sample);
      return;
    }
    final n = turn;
    final action = await ask(t('Tin nhắn', 'Message'), {
      for (final o in options) o.name: t.action(o.name),
      if (options.contains(msg.Tool.reply) && m.body.isNotEmpty)
        'quote': t('Trích một đoạn', 'Quote part'),
    });
    if (action == null ||
        !valid(n) ||
        demo ||
        room != source ||
        line(m.id)?.revision != m.revision)
      return;
    switch (action) {
      case 'select':
        select(m);
      case 'reply':
        replyTo(m);
      case 'quote':
        final q = await _quoteInput(m.body);
        if (valid(n) &&
            q != null &&
            q.isNotEmpty &&
            m.body.contains(q) &&
            line(m.id)?.revision == m.revision)
          replyTo(m, excerpt: q);
      case 'edit':
        editLine(m);
      case 'reaction':
        final e = await _pickReaction(m, source, n);
        if (e != null && valid(n)) await react(m, e == 'remove' ? '' : e);
      case 'details':
        await _lineDetails(m, source, n);
      case 'pin':
      case 'unpin':
        final kind = active?.kind;
        bool allowed() =>
            _allowsLine(m, source, n, action) &&
            active?.kind == kind &&
            active?.canPin == true;
        if (!allowed()) return;
        final scope = switch (kind) {
          'saved' => 'self',
          'group' => 'all',
          'direct' => await ask(t.action(action), {
            'self': t('Chỉ mình tôi', 'Only me'),
            'all': t('Cả hai người', 'Both people'),
          }),
          _ => null,
        };
        if (scope == null || !allowed()) return;
        await work(
          () async =>
              allowed() &&
              await chat.messages.interact(
                source,
                m.id,
                m.revision,
                api.operation(),
                action,
                scope: scope,
              ) &&
              valid(n) &&
              !demo &&
              room == source &&
              await chat.start(),
        );
      default:
        selected
          ..clear()
          ..[m.id] = m.revision;
        await batch(action);
        if (valid(n) &&
            !demo &&
            room == source &&
            action == 'copy' &&
            selected.length == 1 &&
            selected[m.id] == m.revision) {
          selected.clear();
          redraw();
        }
    }
  }

  Future<void> setTimer() async {
    final r = active, n = turn;
    if (r == null ||
        !r.canTime ||
        r.id.trim().isEmpty ||
        r.revision <= 0 ||
        r.policyRevision <= 0) return;
    bool current() {
      if (!valid(n) || demo) return false;
      final row = active;
      return row != null &&
          row.id == r.id &&
          row.revision == r.revision &&
          row.policyRevision == r.policyRevision &&
          row.canTime;
    }

    if (!current()) return;
    final unit = await ask(t('Tự xóa tin mới', 'Auto-delete new messages'), {
      for (final v in PeriodUnit.values)
        v.name: (t.vi
            ? ['Tắt', 'Phút', 'Giờ', 'Ngày', 'Tháng', 'Năm']
            : ['Off', 'Minutes', 'Hours', 'Days', 'Months', 'Years'])[v.index],
    });
    if (!current() || unit == null ||
        !PeriodUnit.values.any((v) => v.name == unit)) return;
    final period = PeriodUnit.values.byName(unit);
    final int amount;
    if (period == PeriodUnit.off) {
      amount = 0;
    } else {
      if (!current()) return;
      final value = await input(t('Thời hạn', 'Duration'), numeric: true);
      if (!current() || value == null || !RegExp(r'^[0-9]+$').hasMatch(value)) return;
      final parsed = int.tryParse(value, radix: 10);
      if (parsed == null || parsed <= 0) return;
      amount = parsed;
    }
    if (!current()) return;
    await work(() async {
      if (!current()) return false;
      final ok = await chat.retention.changeTimer(
        r.id,
        period,
        amount,
        r.policyRevision,
        api.operation(),
        canSet: active?.canTime == true,
        vietnamese: t.vi,
      );
      return ok;
    });
  }

  Future<void> pins() async {
    if (!mounted || busy) return;
    if (!demo) {
      await _pagedAction('pins');
      return;
    }
    final n = turn, source = room;
    bool current() => mounted && demo && turn == n && room == source && !busy;
    try {
      await _choosePin(current);
    } catch (_) {
      return;
    }
  }

  Future<void> _choosePin(
    bool Function() current, {
    Future<void> Function()? loadOlder,
  }) async {
    const older = ':older:';
    bool eligible(LineView m) =>
        m.id != older && m.pinned && !m.removed && !_isNotice(m);
    if (!current()) return;
    final pinned = lines.where(eligible).toList();
    if (!current()) return;
    final revisions = {for (final m in pinned) m.id: m.revision};
    final options = {
      for (final m in pinned)
        m.id: m.body.isEmpty ? t.action(m.kind) : m.body,
      if (loadOlder != null)
        older: t('Tải tin nhắn cũ hơn', 'Load older messages'),
    };
    if (!current()) return;
    final id = await ask(t('Tin đã ghim', 'Pinned messages'), options);
    if (!current() || id == null) return;
    if (id == older) {
      if (loadOlder != null && current()) await loadOlder();
      return;
    }
    if (!revisions.containsKey(id)) return;
    final m = line(id);
    if (!current() || m == null || m.id != id ||
        m.revision != revisions[id] || !eligible(m) || !current()) return;
    await jumpTo(id);
  }

  Future<void> _pagedAction(String action) async {
    if (!mounted || demo || busy) return;
    try {
      final source = room, n = turn;
      final owner = chat;
      final epoch = owner.session.epoch;
      final readTurn = owner.access.bindReadTurn();
      final view = widget.view;
      if (view == null) return;
      final version = view.version, viewRoom = view.room;
      bool fence() =>
          mounted &&
          view.version == version &&
          view.room == viewRoom &&
          viewRoom == source &&
          mounted && turn == n && !demo &&
          identical(chat, owner) && owner.session.epoch == epoch &&
          readTurn() && identical(widget.view, view) && room == source;
      if (!fence() || busy) return;
      final frozen = Map<String, int>.unmodifiable(selected);
      bool sameSelection() =>
          selected.length == frozen.length &&
          frozen.entries.every((e) => selected[e.key] == e.value);
      bool current({bool inWork = false}) {
        if (!fence() || (!inWork && busy)) return false;
        final allowed = valid(n);
        if (!fence() || !allowed) return false;
        final row = active;
        if (!fence() || row?.id != source) return false;
        if (action != 'pins') {
          if (frozen.isEmpty || !sameSelection()) return false;
          final visible = lines;
          if (!fence()) return false;
          for (final e in frozen.entries) {
            if (!visible.any((m) => m.id == e.key &&
                m.revision == e.value && !m.removed && !_isNotice(m))) {
              return false;
            }
          }
          if (!sameSelection()) return false;
        }
        return fence() && (inWork || !busy);
      }

      if (!current()) return;
      if (action == 'pins') {
        final older = view.older;
        if (!fence() || busy) return;
        Future<void> loadOlder() async {
          if (!current() || !view.older || !fence() || busy) return;
          await work(() async {
            if (!current(inWork: true) || !view.older || !fence()) return false;
            final ok = await owner.openRoom(source, older: true);
            return fence() && ok;
          });
        }

        await _choosePin(
          () => current(),
          loadOlder: older ? loadOlder : null,
        );
        return;
      }

      const more = ':more:';
      final cursor = owner.inbox.nextCursor;
      if (!fence() || busy) return;
      final canLoad = cursor != null && cursor.trim().isNotEmpty;
      bool pageCurrent({bool inWork = false}) {
        if (!current(inWork: inWork)) return false;
        final next = owner.inbox.nextCursor;
        return fence() && next == cursor && sameSelection() &&
            (inWork || !busy);
      }

      final projected = rows;
      if (!fence() || busy) return;
      final saving = action == 'save';
      final saved = projected.where((r) => r.kind == 'saved').toList();
      final offered = <String, String>{
        if (!saving)
          for (final r in projected)
            if (r.canWrite && r.id.isNotEmpty && r.id != more) r.id: r.title,
      };
      if (!pageCurrent()) return;
      String destination;
      if (saving && saved.isNotEmpty) {
        if (saved.length != 1 || !saved.single.canWrite ||
            saved.single.id.isEmpty || saved.single.id == more) {
          if (pageCurrent()) issue(t.denied);
          return;
        }
        destination = saved.single.id;
      } else {
        if (saving && !canLoad) {
          if (pageCurrent()) issue(t.denied);
          return;
        }
        final options = {
          ...offered,
          if (canLoad) more: t('Tải thêm cuộc trò chuyện', 'Load more chats'),
        };
        final title = saving
            ? t('Chưa thấy Tin đã lưu. Tải thêm rồi chọn Lưu lại.',
                'Saved messages not found yet. Load more, then choose Save again.')
            : t.action(action);
        if (!pageCurrent()) return;
        final to = await ask(title, options);
        if (!pageCurrent() || to == null) return;
        if (to == more) {
          if (!canLoad || !pageCurrent()) return;
          await work(() async {
            if (!pageCurrent(inWork: true)) return false;
            final ok = await owner.inbox.loadInbox(cursor: cursor);
            return fence() && ok;
          });
          return;
        }
        if (saving || !offered.containsKey(to)) return;
        destination = to;
      }

      bool writable({bool inWork = false}) {
        if (!pageCurrent(inWork: inWork)) return false;
        final latest = rows;
        if (!fence()) return false;
        final matches = latest.where((r) =>
            saving ? r.kind == 'saved' : r.id == destination).toList();
        final allowed = matches.length == 1 &&
            matches.single.id == destination && matches.single.canWrite;
        return fence() && allowed && pageCurrent(inWork: inWork);
      }

      bool author = false;
      if (!saving) {
        if (!writable()) return;
        final mode = await ask(t('Tên người gửi gốc', 'Original sender'), {
          'hide': t('Ẩn tên', 'Hide name'),
          'show': t('Hiện tên', 'Show name'),
        });
        if (!writable() || (mode != 'hide' && mode != 'show')) return;
        author = mode == 'show';
      }
      if (!writable()) return;
      await work(() async {
        if (!writable(inWork: true)) return false;
        final ok = await api.applySelection(
          source,
          frozen,
          action == 'save' ? 'forward' : action,
          dest: destination,
          showAuthor: author,
          both: false,
        );
        if (!fence() || !ok || !pageCurrent(inWork: true)) return false;
        selected.clear();
        return true;
      });
    } catch (_) {
      return;
    }
  }

  Future<void> configureMute(RowView r) async {
    if (!live || busy || demo || (r.kind != 'direct' && r.kind != 'group'))
      return;
    final n = turn;
    final owner = chat;
    final epoch = owner.session.epoch;
    bool current() =>
        valid(n) &&
        !demo &&
        room == r.id &&
        active?.revision == r.revision &&
        identical(chat, owner) &&
        owner.session.epoch == epoch;
    if (!current()) return;
    final choice = await ask(t('Tắt thông báo', 'Mute notifications'), {
      'oneHour': t('1 giờ', '1 hour'),
      'eightHours': t('8 giờ', '8 hours'),
      'day': t('1 ngày', '1 day'),
      'week': t('1 tuần', '1 week'),
      'month': t('1 tháng', '1 month'),
      'forever': t('Vô thời hạn', 'Forever'),
      'custom': t('Tùy chỉnh số phút', 'Custom minutes'),
      'unmute': t('Bật lại thông báo', 'Unmute'),
    });
    if (choice == null || !current()) return;
    final unmute = choice == 'unmute';
    int? minutes;
    if (choice == 'custom') {
      final value = await input(
        t('Số phút (1–525600)', 'Minutes (1–525600)'),
        numeric: true,
      );
      if (value == null || !current()) return;
      minutes = int.tryParse(value.trim(), radix: 10);
      if (minutes == null || minutes < 1 || minutes > 525600) return;
    }
    String? exceptions;
    if (!unmute) {
      exceptions = await ask(
        t('Vẫn nhận thông báo', 'Still notify me about'),
        {
          if (r.kind == 'group') ...{
            'both': t('Lượt nhắc và trả lời', 'Mentions and replies'),
            'mentions': t('Chỉ lượt nhắc', 'Mentions only'),
          },
          'replies': t('Chỉ tin trả lời', 'Replies only'),
          'neither': t('Không nhận thông báo', 'Neither'),
        },
      );
      if (exceptions == null || !current()) return;
    }
    await work(() async {
      if (!current()) return false;
      final o = await api.preferences();
      if (!current()) return false;
      DateTime? until;
      if (!unmute) {
        final now = chat.history.rights.trustedNow();
        if (now == null) return false;
        final period = MutePeriod.values.byName(choice);
        until = chat.alerts.muteDeadline(
          period,
          now,
          custom: minutes == null ? null : now.add(Duration(minutes: minutes)),
        );
      }
      if (!current()) return false;
      final revision = await chat.alerts.save(
        o.kinds,
        o.sound,
        o.vibrate,
        o.badge,
        o.tone,
        o.ring,
        o.tones,
        o.alertVersion,
        api.operation(),
        room: r.id,
        until: until,
        mentions: unmute
            ? o.mentions
            : exceptions == 'both' || exceptions == 'mentions',
        replies: unmute
            ? o.replies
            : exceptions == 'both' || exceptions == 'replies',
        unmute: unmute,
      );
      if (revision != o.alertVersion + 1 || !current()) return false;
      return await chat.inbox.loadInbox();
    });
  }

  Widget infoPanel() {
    final r = active;
    if (r == null)
      return empty(t.denied, Icons.lock_outline, action: t.back, onTap: back);
    return ListView(
      padding: const EdgeInsets.all(12),
      children: [
        Align(
          alignment: Alignment.centerLeft,
          child: icon(t.back, Icons.arrow_back, back),
        ),
        Center(child: avatar(r, radius: 40)),
        const SizedBox(height: 10),
        Text(
          r.title,
          style: Theme.of(context).textTheme.titleLarge,
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 18),
        ListTile(
          leading: const Icon(Icons.search),
          title: Text(t.search),
          onTap: () => search(true),
        ),
        ListTile(
          leading: const Icon(Icons.photo_library_outlined),
          title: Text(t('Ảnh, video và tệp', 'Media and files')),
          onTap: () => go('S12', room),
        ),
        ListTile(
          leading: const Icon(Icons.push_pin_outlined),
          title: Text(t('Tin đã ghim', 'Pinned messages')),
          onTap: pins,
        ),
        if (r.canTime)
          ListTile(
            leading: const Icon(Icons.timer_outlined),
            title: Text(t('Tự xóa tin mới', 'Auto-delete new messages')),
            onTap: setTimer,
          ),
        if (r.kind == 'direct' || r.kind == 'group')
          ListTile(
            leading: Icon(
              r.muted ? Icons.notifications_off_outlined : Icons.notifications_outlined,
            ),
            title: Text(
              r.muted
                  ? t('Đổi thời gian tắt hoặc bật lại thông báo', 'Change mute or unmute')
                  : t('Tắt thông báo', 'Mute notifications'),
            ),
            onTap: busy || demo ? null : () => configureMute(r),
          ),
        if (r.kind == 'group')
          ListTile(
            leading: const Icon(Icons.group_outlined),
            title: Text(t('Quản lý nhóm', 'Manage group')),
            onTap: () => go('S14', room),
          ),
        if (r.kind == 'direct')
          ListTile(
            leading: const Icon(Icons.person_outline),
            title: Text(t('Xem hồ sơ', 'View profile')),
            onTap: () => go('S18', room),
          ),
        ListTile(
          leading: const Icon(Icons.more_horiz),
          title: Text(t('Quản lý cuộc trò chuyện', 'Manage chat')),
          onTap: () => rowMenu(r, Entry.key),
        ),
      ],
    );
  }

  // A bubble can rebuild during a slow drag. Its existing key stays stable.
  static final _replyDrags = Expando<({double start, double left})>();

  Widget bubble(LineView m, bool join) {
    if (_isNotice(m)) {
      return Padding(
        key: keys.putIfAbsent(m.id, () => GlobalKey()),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 5),
        child: Center(
          child: Text(
            m.removed
                ? t.deleted
                : m.kind == 'peer.restarted'
                ? t.peerRestart
                : t.groupNotice(m.kind, m.sender),
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ),
      );
    }
    final source = room, n = turn;
    final own = m.mine;
    final dark = colors.brightness == Brightness.dark;
    final sent = dark
        ? Color.lerp(colors.secondaryContainer, colors.primary, .23)!
        : colors.primary;
    final ink = own && !dark ? colors.onPrimary : colors.onSurface;
    final picked = selected.containsKey(m.id);
    final origin = line(m.origin);
    final body = m.removed
        ? t.deleted
        : m.body.isEmpty
        ? t.action(m.kind)
        : m.body;
    final bubbleKey = keys.putIfAbsent(m.id, () => GlobalKey());
    final card = Container(
      padding: EdgeInsets.only(
        left: 12,
        right: 12,
        top: join ? 3 : 10,
        bottom: 2,
      ),
      color: picked || highlight == m.id
          ? colors.primary.withValues(alpha: .14)
          : null,
      child: Align(
        alignment: own ? Alignment.centerRight : Alignment.centerLeft,
        child: FractionallySizedBox(
          widthFactor: .88,
          child: Align(
            alignment: own ? Alignment.centerRight : Alignment.centerLeft,
            child: GestureDetector(
              onLongPress: () => menu(m),
              onSecondaryTap: () => menu(m),
              onDoubleTap: () => react(m, '❤️'),
              onHorizontalDragDown: (d) {
                final x = d.globalPosition.dx;
                _replyDrags[bubbleKey] = (start: x, left: x);
              },
              onHorizontalDragUpdate: (d) {
                final drag = _replyDrags[bubbleKey];
                final x = d.globalPosition.dx;
                if (drag != null && x < drag.left) {
                  _replyDrags[bubbleKey] = (start: drag.start, left: x);
                }
              },
              onHorizontalDragCancel: () => _replyDrags[bubbleKey] = null,
              onHorizontalDragEnd: (d) {
                final drag = _replyDrags[bubbleKey];
                _replyDrags[bubbleKey] = null;
                if (drag == null) return;
                final x = d.globalPosition.dx;
                final velocity = d.primaryVelocity ?? 0;
                final distance = drag.start - x;
                // Reversing direction or pulling back cancels the gesture.
                if (distance <= 0 ||
                    velocity > 0 ||
                    x - drag.left >= 18 ||
                    (distance < 48 && velocity >= -100)) {
                  return;
                }
                if (selected.isNotEmpty) {
                  select(m, range: true);
                  return;
                }
                replyTo(m);
              },
              child: Material(
                color: (own ? sent : colors.surface).withValues(
                  alpha: MediaQuery.highContrastOf(context)
                      ? 1
                      : own
                      ? .97
                      : .94,
                ),
                borderRadius: BorderRadius.horizontal(
                  left: Radius.circular(join && !own ? 9 : 20),
                  right: Radius.circular(join && own ? 9 : 20),
                ),
                child: InkWell(
                  borderRadius: BorderRadius.circular(18),
                  onTap: () {
                    final range = HardwareKeyboard.instance.isShiftPressed;
                    if (range || selected.isNotEmpty) {
                      select(m, range: range);
                      return;
                    }
                    if (!demo &&
                        !m.removed &&
                        {'file', 'voice', 'video', 'image'}.contains(m.kind)) {
                      work(() => chat.history.tapAttachment(room, m.id));
                      return;
                    }
                    menu(m);
                  },
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 10,
                    ),
                    child: DefaultTextStyle(
                      style: TextStyle(color: ink, fontSize: 16, height: 1.32),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          if (!own &&
                              !join &&
                              active?.kind == 'group' &&
                              !m.removed)
                            Text(
                              m.sender,
                              style: TextStyle(
                                color: colors.primary,
                                fontWeight: FontWeight.bold,
                                fontSize: 13,
                              ),
                            ),
                          if (!m.removed &&
                              m.excerpt != null &&
                              origin != null &&
                              !origin.removed)
                            InkWell(
                              onTap: () => jumpTo(origin.id),
                              child: Container(
                                padding: const EdgeInsets.all(8),
                                margin: const EdgeInsets.only(bottom: 5),
                                decoration: BoxDecoration(
                                  color: ink.withValues(alpha: .09),
                                  borderRadius: BorderRadius.circular(10),
                                ),
                                child: Text(
                                  m.excerpt!,
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(fontSize: 14),
                                ),
                              ),
                            ),
                          Text(body),
                          if (!m.removed && m.reactionCounts.isNotEmpty)
                            Wrap(
                              spacing: 5,
                              runSpacing: 3,
                              children: [
                                for (final e in m.reactionCounts.entries)
                                  if (e.key.trim().isNotEmpty && e.value > 0)
                                    ActionChip(
                                      visualDensity: VisualDensity.compact,
                                      materialTapTargetSize:
                                          MaterialTapTargetSize.shrinkWrap,
                                      backgroundColor: colors.surface,
                                      labelStyle: TextStyle(
                                        color: colors.onSurface,
                                        fontSize: 14,
                                      ),
                                      label: Text('${e.key.trim()} ${e.value}'),
                                      onPressed: () {
                                        final range = HardwareKeyboard
                                            .instance.isShiftPressed;
                                        if (range || selected.isNotEmpty) {
                                          select(m, range: range);
                                          return;
                                        }
                                        _lineDetails(m, source, n);
                                      },
                                    ),
                              ],
                            ),
                          const SizedBox(height: 3),
                          IconTheme(
                            data: IconThemeData(color: ink),
                            child: Wrap(
                              spacing: 5,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                if (m.edited && !m.removed)
                                  Text(
                                    t('Đã chỉnh sửa', 'Edited'),
                                    style: const TextStyle(fontSize: 11),
                                  ),
                                if (m.pinned)
                                  const Icon(Icons.push_pin, size: 14),
                                Text(
                                  clock(m.sent),
                                  style: const TextStyle(fontSize: 11),
                                ),
                                if (own && m.state.isNotEmpty) ...[
                                  status(m.state),
                                  if ({'read', 'seen'}.contains(m.state))
                                    Text(
                                      t.action('seen'),
                                      style: const TextStyle(fontSize: 11),
                                    ),
                                ],
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
    return Listener(
      key: bubbleKey,
      // A platform cancellation can also end a drag that already won.
      onPointerCancel: (_) => _replyDrags[bubbleKey] = null,
      child: card,
    );
  }

  String? _headerMetadata(RowView r) {
    if (r.kind != 'direct' && r.kind != 'group') return null;
    if (r.activity == 'typing') return t('Đang nhập…', 'Typing…');
    if (r.activity == 'recording') return t('Đang ghi âm…', 'Recording…');
    if (r.kind == 'group') {
      if (r.memberCount <= 0) return null;
      return t(
        '${r.memberCount} thành viên',
        r.memberCount == 1 ? '1 member' : '${r.memberCount} members',
      );
    }
    if (r.online == true) return t('Đang trực tuyến', 'Online');
    final date = r.lastSeen?.toLocal();
    if (date == null) return null;
    final day = MaterialLocalizations.of(context).formatMediumDate(date);
    final time = clock(date);
    return t('Truy cập lần cuối $day lúc $time', 'Last seen $day at $time');
  }

  Widget _threadHeader({
    required List<Widget> identity,
    required List<Widget> actions,
  }) => LayoutBuilder(
    builder: (context, box) {
      final buttons = actions.length + (wide ? 0 : 1);
      final titleWidth = MediaQuery.textScalerOf(context).scale(16) * 7;
      // Reserve the avatar, gap and horizontal insets before fitting actions.
      if (box.maxWidth >= buttons * kMinInteractiveDimension + 58 + titleWidth) {
        return Row(children: [...identity, ...actions]);
      }
      return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(children: identity),
          Wrap(alignment: WrapAlignment.end, children: actions),
        ],
      );
    },
  );

  DateTime? _visibleDay(LineView m) =>
      m.removed || _isNotice(m) ? null : m.sent?.toLocal();

  Widget _dayHeader(DateTime date, DateTime today) {
    final yesterday = DateTime(today.year, today.month, today.day - 1);
    final label = DateUtils.isSameDay(date, today)
        ? t('Hôm nay', 'Today')
        : DateUtils.isSameDay(date, yesterday)
        ? t('Hôm qua', 'Yesterday')
        : MaterialLocalizations.of(context).formatShortDate(date);
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 12, 12, 2),
      child: Semantics(
        header: true,
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: colors.surfaceContainerHigh,
            borderRadius: BorderRadius.circular(16),
          ),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
            child: Text(
              label,
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                color: colors.onSurface,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _threadLine(
    LineView m,
    List<LineView> items,
    int j,
    DateTime today,
  ) {
    final date = _visibleDay(m);
    if (date == null) return bubble(m, false);

    // Skip undated rows for the label only. A join requires a direct neighbor.
    for (var k = j - 1; k >= 0; k--) {
      final previous = items[k];
      final older = _visibleDay(previous);
      if (older == null) continue;
      if (!DateUtils.isSameDay(older, date)) break;
      final join = k == j - 1 &&
          previous.mine == m.mine &&
          previous.sender == m.sender;
      return bubble(m, join);
    }
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [_dayHeader(date, today), bubble(m, false)],
    );
  }

  Widget thread() {
    final r = active;
    if (r == null)
      return empty(t.denied, Icons.lock_outline, action: t.back, onTap: back);
    final metadata = _headerMetadata(r);
    final today = DateTime.now();
    final items = lines, more = widget.view?.older == true;
    final remaining = rows
        .where((v) => v.id != room)
        .fold(0, (v, e) => v + e.badge);
    return ColoredBox(
      color: widget.wallpaper == 'plain'
          ? colors.surface
          : Color.lerp(
              colors.surface,
              colors.secondaryContainer,
              widget.wallpaper == 'sea' ? .92 : .54,
            )!,
      child: Column(
        children: [
          Material(
            color: colors.surface,
            child: _threadHeader(
              identity: [
                if (!wide)
                  Badge(
                    offset: const Offset(-6, 3),
                    isLabelVisible: remaining > 0,
                    label: Text(remaining > 99 ? '99+' : '$remaining'),
                    child: icon(t.back, Icons.arrow_back, back),
                  ),
                Expanded(
                  child: InkWell(
                    onTap: () {
                      info = !info;
                      redraw();
                    },
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        vertical: 10,
                        horizontal: 6,
                      ),
                      child: Row(
                        children: [
                          avatar(r, radius: 19),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  r.title,
                                  maxLines: metadata == null ? 2 : 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: Theme.of(context).textTheme.titleMedium,
                                ),
                                if (metadata != null)
                                  Text(
                                    metadata,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: Theme.of(context).textTheme.bodySmall,
                                  ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ],
              actions: [
                if (r.canCall)
                  icon(
                    t('Gọi thoại', 'Voice call'),
                    Icons.phone_outlined,
                    () => go(r.kind == 'group' ? 'S17' : 'S16', room),
                  ),
                if (r.canCall)
                  icon(
                    t('Gọi video', 'Video call'),
                    Icons.videocam_outlined,
                    () => go(r.kind == 'group' ? 'S17' : 'S16', room),
                  ),
                icon(t('Thông tin', 'Info'), Icons.more_vert, () {
                  info = !info;
                  redraw();
                }),
              ],
            ),
          ),
          if (selected.isNotEmpty)
            Material(
              child: Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  icon(t.cancel, Icons.close, () {
                    selected.clear();
                    redraw();
                  }),
                  Text('${selected.length}'),
                  for (final e in {
                    'copy': Icons.copy,
                    'forward': Icons.forward,
                    'save': Icons.bookmark_add_outlined,
                    'delete': Icons.delete_outline,
                  }.entries)
                    icon(t.action(e.key), e.value, () => batch(e.key)),
                ],
              ),
            ),
          if (items.any((v) => v.pinned && !_isNotice(v)))
            TextButton.icon(
              onPressed: pins,
              icon: const Icon(Icons.push_pin_outlined),
              label: Text(t('Tin đã ghim', 'Pinned messages')),
            ),
          Expanded(
            child: items.isEmpty
                ? empty(
                    t('Chưa có tin nhắn', 'No messages yet'),
                    Icons.chat_outlined,
                  )
                : NotificationListener<ScrollEndNotification>(
                    onNotification: (notice) {
                      if (notice.depth == 0 &&
                          notice.metrics.extentAfter < 48 &&
                          more &&
                          !busy &&
                          notice.dragDetails != null)
                        work(() => chat.openRoom(room, older: true));
                      return false;
                    },
                    child: ListView.builder(
                      controller: scroll,
                      reverse: true,
                      padding: const EdgeInsets.symmetric(vertical: 12),
                      itemCount: items.length + (more ? 1 : 0),
                      itemBuilder: (_, i) {
                        final j = items.length - i - 1;
                        if (j < 0)
                          return TextButton(
                            onPressed: () =>
                                work(() => chat.openRoom(room, older: true)),
                            child: Text(t('Tải tin cũ', 'Load older messages')),
                          );
                        final m = items[j];
                        return _threadLine(
                          m,
                          items,
                          j,
                          today,
                        );
                      },
                    ),
                  ),
          ),
          if (prior != null)
            TextButton.icon(
              onPressed: restoreReading,
              icon: const Icon(Icons.undo),
              label: Text(t('Trở lại chỗ đang đọc', 'Back to reading')),
            ),
          if (r.canWrite)
            composer(r)
          else
            Padding(
              padding: const EdgeInsets.all(12),
              child: Text(t('Chỉ đọc', 'Read only')),
            ),
        ],
      ),
    );
  }
}
