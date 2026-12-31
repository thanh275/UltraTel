part of 'home.dart';

final class _PollLine {
  final controller = TextEditingController();
  final focus = FocusNode();
  String get text => controller.text;
  bool get composing => !controller.value.composing.isCollapsed;

  void dispose() {
    focus.dispose();
    controller.dispose();
  }
}

final class _PollDialog extends StatefulWidget {
  const _PollDialog(this.t);
  final Copy t;

  @override
  State<_PollDialog> createState() => _PollDialogState();
}

final class _PollDialogState extends State<_PollDialog> {
  final _fields = [_PollLine(), _PollLine(), _PollLine()];
  _PollLine? _invalid;
  String _reason = '';
  Copy get t => widget.t;

  @override
  void dispose() {
    for (final field in _fields) {
      field.dispose();
    }
    super.dispose();
  }

  void _add() {
    final field = _PollLine();
    setState(() => _fields.add(field));
    field.focus.requestFocus();
  }

  void _remove(_PollLine field) {
    final index = _fields.indexOf(field);
    if (index < 1 || _fields.length <= 3) return;
    setState(() {
      _fields.removeAt(index);
      if (_invalid == field) _invalid = null;
    });
    if (field.focus.hasFocus) {
      final next = index < _fields.length ? _fields[index] : _fields.last;
      next.focus.requestFocus();
    }
    WidgetsBinding.instance.addPostFrameCallback((_) => field.dispose());
  }

  void _changed(_PollLine field) {
    if (_invalid != null) setState(() => _invalid = null);
    if (field.composing || !field.text.contains('\n')) return;
    final lines = field.text
        .split('\n')
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
    if (lines.length < 2) return;
    // Keep existing answers after the pasted lines. Only reuse empty fields.
    var index = _fields.indexOf(field);
    if (index < 0) return;
    setState(() {
      field.controller.text = lines.first;
      for (final line in lines.skip(1)) {
        index++;
        if (index == _fields.length ||
            _fields[index].text.isNotEmpty ||
            _fields[index].composing) {
          _fields.insert(index, _PollLine());
        }
        _fields[index].controller.text = line;
      }
    });
    _fields[index].focus.requestFocus();
  }

  void _reject(_PollLine field, String message) {
    setState(() {
      _invalid = field;
      _reason = message;
    });
    field.focus.requestFocus();
  }

  void _confirm() {
    if (ModalRoute.of(context)?.isCurrent != true) return;
    for (final field in _fields) {
      if (field.composing) {
        _reject(
          field,
          t('Hoàn tất nhập chữ trước khi xác nhận.', 'Finish typing before confirming.'),
        );
        return;
      }
    }
    if (_fields.first.text.trim().isEmpty) {
      _reject(_fields.first, t('Nhập câu hỏi.', 'Enter a question.'));
      return;
    }
    final value = _fields.map((field) => field.text).join('\n').trim();
    if (value.split('\n').where((line) => line.trim().isNotEmpty).length < 3) {
      _reject(
        _fields.firstWhere((field) => field.text.trim().isEmpty),
        t('Nhập ít nhất hai lựa chọn.', 'Enter at least two options.'),
      );
      return;
    }
    Navigator.pop(context, value);
  }

  Widget _input(int i, _PollLine field) {
    final last = i == _fields.length - 1;
    return TextField(
      key: ObjectKey(field),
      controller: field.controller,
      focusNode: field.focus,
      autofocus: i == 0,
      autocorrect: false,
      enableSuggestions: false,
      enableIMEPersonalizedLearning: false,
      keyboardType: TextInputType.multiline,
      minLines: 1,
      maxLines: 3,
      textInputAction: last ? TextInputAction.done : TextInputAction.next,
      onChanged: (_) => _changed(field),
      onEditingComplete: () {
        final index = _fields.indexOf(field);
        if (index < 0 || field.composing) return;
        if (index == _fields.length - 1) {
          field.focus.unfocus();
        } else {
          _fields[index + 1].focus.requestFocus();
        }
      },
      decoration: InputDecoration(
        labelText: i == 0
            ? t('Câu hỏi', 'Question')
            : t('Lựa chọn $i', 'Option $i'),
        errorText: _invalid == field ? _reason : null,
        errorMaxLines: 5,
        suffixIcon: i > 0 && _fields.length > 3
            ? IconButton(
                tooltip: t('Bỏ lựa chọn $i', 'Remove option $i'),
                onPressed: () => _remove(field),
                icon: const Icon(Icons.remove_circle_outline),
              )
            : null,
      ),
    );
  }

  @override
  Widget build(BuildContext context) => Dialog(
    insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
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
              header: true,
              namesRoute: true,
              child: Text(
                t('Bình chọn nhóm', 'Group poll'),
                style: Theme.of(context).textTheme.titleLarge,
              ),
            ),
            Text(
              t(
                'Nhập ít nhất hai lựa chọn. Bạn có thể dán cả bình chọn vào ô câu hỏi, mỗi dòng một mục.',
                'Enter at least two options. You can paste the whole poll into the question field, one item per line.',
              ),
            ),
            for (final (i, field) in _fields.indexed) _input(i, field),
            OutlinedButton.icon(
              onPressed: _add,
              icon: const Icon(Icons.add),
              label: Text(t('Thêm lựa chọn', 'Add option')),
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
                FilledButton(onPressed: _confirm, child: Text(t.confirm)),
              ],
            ),
          ],
        ),
      ),
    ),
  );
}

extension Compose on HomeState {
  void resetEdit() {
    if (editing != null) {
      text.text = original;
      original = '';
    }
    editing = quote = quotedText = null;
    redraw();
  }

  void draftChanged(String s) {
    if (demo || editing != null) return;
    dirty = true;
    draftTimer?.cancel();
    if (draftInFlight) return;
    draftTimer = Timer(const Duration(milliseconds: 700), saveDraft);
  }

  Future<void> saveDraft() async {
    if (demo ||
        !live ||
        room.isEmpty ||
        !dirty ||
        draftInFlight ||
        editing != null ||
        busy)
      return;
    final n = turn, id = room, value = text.text, version = draftRev;
    final owner = chat, source = api, epoch = owner.session.epoch;
    final bound = owner.session.gate.bindProjection();
    draftTimer?.cancel();
    draftInFlight = true;
    var reschedule = false;
    try {
      final gen = owner.history.rights.generation;
      bool here() => valid(n) && !demo && room == id && identical(owner, chat) &&
          identical(source, api) && owner.session.epoch == epoch && draftRev == version;
      bool current() => here() && bound(gen) && owner.history.rights.generation == gen && here();
      bool ready() {
        if (!current() || editing != null || busy) return false;
        reschedule = text.text != value;
        return !reschedule;
      }
      if (!current()) return;
      final ref = value.isEmpty ? null : await source.sealDraft(id, value);
      if (!ready()) return;
      final operation = source.operation();
      if (!ready()) return;
      final next = await owner.history.saveDraft(id, version, operation, ref);
      if (!current()) return;
      if (next != null && next == version + 1) {
        draftRev = next;
        dirty = text.text != value;
        reschedule = dirty && editing == null && !busy;
      } else {
        issue(t('Chưa đồng bộ nháp', 'Draft not synced'));
      }
    } catch (_) {
      if (valid(n)) issue(t.unavailable);
    } finally {
      if (valid(n)) {
        draftInFlight = false;
        if (reschedule && dirty) draftChanged(text.text);
        redraw();
      }
    }
  }

  Future<void> send() async {
    if (!live ||
        active?.canWrite != true ||
        busy ||
        text.text.trim().isEmpty ||
        !text.value.composing.isCollapsed)
      return;
    if (demo) {
      issue(t.sample);
      return;
    }
    if (draftInFlight) {
      issue(
        t(
          'Đang lưu nháp. Vui lòng thử lại.',
          'Saving draft. Try again shortly.',
        ),
      );
      return;
    }
    if (failed != null) {
      issue(
        t(
          'Thử lại hoặc bỏ tin chưa gửi trước.',
          'Retry or discard the previous message first.',
        ),
      );
      return;
    }
    final message = text.text,
        n = turn,
        id = room,
        r = active!,
        q = line(quote),
        edit = line(editing);
    if (quote != null && (q == null || q.removed) ||
        editing != null &&
            (edit == null || !tools(edit).contains(msg.Tool.edit))) {
      resetEdit();
      issue(t.denied);
      return;
    }
    draftTimer?.cancel();
    final owner = chat, source = api;
    final epoch = owner.session.epoch;
    final bound = owner.session.gate.bindProjection();
    final op = source.operation();
    final version = draftRev > 0 ? draftRev : null;
    final slot = msg.SendSlot(op, id, version);
    var waiting = true, dispatched = false;
    int? generation;
    bool same() {
      bool here() => valid(n) && !demo && room == id && identical(owner, chat) &&
          identical(source, api) && owner.session.epoch == epoch;
      try {
        return here() && owner.session.open && generation != null &&
            owner.history.rights.generation == generation && bound(generation!) && here();
      } catch (_) {
        return false;
      }
    }
    void consume() {
      if (text.text == message) text.clear();
      dirty = text.text.isNotEmpty;
      draftRev = 0;
      failed = null;
      failedBody = null;
      resetEdit();
    }
    try {
      await work(() async {
        generation = owner.history.rights.generation;
        if (!same() || !waiting) return false;
        final sealed = await source.seal(
          id,
          message,
          quote: q?.id,
          excerpt: quotedText,
        );
        if (!waiting || !same() ||
            active?.canWrite != true ||
            active?.revision != r.revision ||
            q != null && line(q.id)?.revision != q.revision ||
            edit != null && line(edit.id)?.revision != edit.revision ||
            !same()) return false;
        dispatched = edit == null;
        final done = edit != null
            ? await owner.messages.edit(edit.id, id, sealed.ref, edit.revision, op)
            : await owner.dispatch(
                op,
                id,
                'text',
                sealed.ref,
                r.revision,
                draftVersion: version,
                slot: slot,
                quote: q?.id,
                quoteVersion: q?.revision,
                excerpt: sealed.excerpt,
              );
        if (!waiting || !same() || !done) return false;
        dispatched = false;
        if (edit == null) {
          consume();
        } else {
          resetEdit();
          await owner.start();
        }
        if (waiting && same() && scroll.hasClients) scroll.jumpTo(0);
        return true;
      });
    } finally {
      // work may have stopped waiting while dispatch still owns the write.
      // Keep its original key. A late seal may never start a new dispatch.
      waiting = false;
      if (dispatched && same() && failed == null) {
        final stage = owner.messages.statusFor(slot, id);
        if (stage != null && same() && failed == null) {
          if (_receivedSend(stage)) {
            consume();
          } else {
            failed = slot;
            failedBody = message;
            redraw();
          }
        }
      }
    }
  }

  bool _receivedSend(msg.Stage? s) => s == msg.Stage.accepted ||
      s == msg.Stage.delivered || s == msg.Stage.read;

  Future<void> resend() async {
    final slot = failed, n = turn;
    if (slot == null || !live || demo || active?.canWrite != true) return;
    final owner = chat, target = room, source = api;
    final epoch = owner.session.epoch;
    var waiting = true;
    bool current() => waiting && valid(n) && !demo && room == target &&
        slot.room == target && identical(failed, slot) && identical(source, api) &&
        identical(owner, chat) && owner.session.epoch == epoch;
    bool maySubmit() => current() && active?.canWrite == true && current();
    try {
      await work(() async {
        final stage = owner.messages.statusFor(slot, target);
        if (stage == null || !current()) return false;
        // A late acknowledgement can complete the old operation locally.
        if (!_receivedSend(stage) && (!maySubmit() ||
            !await owner.messages.retry(slot.id, slot: slot, current: maySubmit))) return false;
        if (!current() || !_receivedSend(owner.messages.statusFor(slot, target)) || !current()) {
          return false;
        }
        final matching = (slot.savedRevision ?? 0) == draftRev;
        if (matching && editing == null && text.text == failedBody) text.clear();
        if (!current()) return false;
        failed = null;
        failedBody = null;
        if (matching && editing == null) {
          draftRev = 0;
          dirty = text.text.isNotEmpty;
        }
        if (matching && editing == null) resetEdit();
        await owner.start();
        return true;
      });
    } finally {
      waiting = false;
    }
  }

  bool _attachmentCurrent(RowView r, int n) {
    if (!valid(n) || demo || busy || panel.isNotEmpty || info ||
        room.isEmpty || room != r.id || !r.canWrite ||
        !text.value.composing.isCollapsed ||
        ModalRoute.of(context)?.isCurrent != true)
      return false;
    final current = active;
    return current != null &&
        current.id == r.id &&
        current.revision == r.revision &&
        current.canWrite;
  }

  Future<void> attach(String kind, Object value) async {
    if (demo ||
        !live ||
        busy ||
        panel.isNotEmpty ||
        info ||
        room.isEmpty ||
        !text.value.composing.isCollapsed ||
        ModalRoute.of(context)?.isCurrent != true)
      return;
    final r = active, n = turn;
    if (r == null || !_attachmentCurrent(r, n)) return;
    final Object snapshot;
    // Preliminary filter only. The media adapter must validate and decode in isolation.
    if (kind == 'pasteImage') {
      if (widget.life.web) return;
      if (value is! Uint8List ||
          value.length < 8 ||
          value.length > 16 * 1024 * 1024) {
        issue(t('Không thể nhận ảnh này.', 'Cannot accept this image.'));
        return;
      }
      const png = [137, 80, 78, 71, 13, 10, 26, 10];
      final jpeg = value[0] == 255 && value[1] == 216 && value[2] == 255;
      if (!jpeg && !png.asMap().entries.every((e) => value[e.key] == e.value)) {
        issue(
          t('Chỉ nhận PNG hoặc JPEG.', 'Only PNG or JPEG images are accepted.'),
        );
        return;
      }
      snapshot = Uint8List.fromList(value);
    } else if (kind == 'drop' && widget.life.desktop) {
      if (value is! List ||
          value.isEmpty ||
          value.length > 64 ||
          !value.every(
            (e) => e is String && e.isNotEmpty && !e.contains('\u0000'),
          )) {
        issue(
          t('Không thể nhận danh sách tệp.', 'Cannot accept this file list.'),
        );
        return;
      }
      snapshot = List<String>.unmodifiable(value.cast<String>());
    } else {
      return;
    }
    final result = await ask(t('Gửi vào ${r.title}?', 'Send to ${r.title}?'), {
      'accept': t('Chọn tệp và kiểm tra', 'Review files'),
    });
    if (result == 'accept' &&
        _attachmentCurrent(r, n) &&
        (kind != 'pasteImage' || !widget.life.web))
      await work(() => api.attachItem(r.id, kind, snapshot));
  }

  Future<void> paste() async {
    final n = turn;
    if (demo ||
        !live ||
        widget.life.web ||
        room.isEmpty ||
        panel.isNotEmpty ||
        info ||
        active?.canWrite != true ||
        !text.value.composing.isCollapsed)
      return;
    final r = active;
    if (r == null || !_attachmentCurrent(r, n)) return;
    final bytes = await host.invoke<Uint8List>('paste');
    if (!_attachmentCurrent(r, n) || widget.life.web) return;
    if (bytes != null && bytes.isNotEmpty) {
      await attach('pasteImage', bytes);
    } else {
      issue(t('Không có ảnh để dán', 'No image to paste'));
    }
  }

  Future<String?> _pollInput() async {
    if (!live) return null;
    final n = turn, copy = t;
    final answer = await showDialog<String>(
      context: context,
      builder: (_) => _PollDialog(copy),
    );
    return valid(n) ? answer : null;
  }

  Future<void> addItem(RowView r) async {
    if (demo) {
      issue(t.sample);
      return;
    }
    final n = turn, items = chat.messages.attachments(r.kind == 'group');
    if (!_attachmentCurrent(r, n)) return;
    final allowPaste = !widget.life.web;
    final pick = await ask(t('Đính kèm', 'Attach'), {
      for (final a in items)
        a.name: switch (a) {
          msg.Attachment.library => t('Thư viện', 'Library'),
          msg.Attachment.camera => t('Máy ảnh', 'Camera'),
          _ => t.action(a.name),
        },
      if (allowPaste) 'paste': t('Dán ảnh', 'Paste image'),
    });
    if (pick == null || !_attachmentCurrent(r, n)) return;
    if (pick == 'paste') {
      if (!allowPaste || widget.life.web) return;
      await paste();
      return;
    }
    if (!items.any((a) => a.name == pick)) return;
    if (pick == 'library') {
      go('S11', r.id);
      return;
    }
    Object? content;
    if (pick == 'poll') {
      if (r.kind != 'group' || active?.kind != 'group') return;
      final q = await _pollInput();
      if (q == null || !_attachmentCurrent(r, n) || active?.kind != 'group')
        return;
      final lines = q
          .split('\n')
          .map((s) => s.trim())
          .where((s) => s.isNotEmpty)
          .toList();
      if (lines.length < 3) {
        issue(
          t('Cần ít nhất hai lựa chọn.', 'At least two options are required.'),
        );
        return;
      }
      content = lines;
    }
    await work(() => api.attachItem(r.id, pick, content));
  }

  Future<void> emoji() async {
    bool composing(TextEditingValue v) =>
        v.composing.isValid && !v.composing.isCollapsed;

    if (!live || busy || recording || room.isEmpty || composing(text.value)) {
      return;
    }
    final n = turn, origin = room, editId = editing, replyId = quote;
    final initial = text.value, hadFocus = editor.hasFocus, copy = t;
    final value = await showModalBottomSheet<String>(
      context: context,
      useSafeArea: true,
      isScrollControlled: true,
      requestFocus: true,
      constraints: BoxConstraints(
        maxWidth: 448,
        maxHeight: MediaQuery.sizeOf(context).height * .75,
      ),
      builder: (ctx) => _emojiSheet(ctx, copy),
    );
    if (!valid(n) ||
        room != origin ||
        panel.isNotEmpty ||
        editing != editId ||
        quote != replyId ||
        busy ||
        recording ||
        editor.context == null) {
      return;
    }
    if (value == null) {
      if (hadFocus) editor.requestFocus();
      return;
    }
    final current = text.value;
    if (current.text != initial.text || composing(current)) return;

    // Text selections use UTF-16 offsets. Never remove a partial character.
    int boundary(String source, int at) {
      var offset = 0;
      for (final cluster in source.characters) {
        if (at == offset) return at;
        final next = offset + cluster.length;
        if (at < next) return next;
        offset = next;
      }
      return offset;
    }

    // Moving focus to the sheet can temporarily clear the selection.
    final s = initial.selection.isValid ? initial.selection : current.selection;
    final source = current.text;
    if (s.end > source.length) return;
    final end = s.isValid ? boundary(source, s.end) : source.length;
    final start = s.isValid && !s.isCollapsed ? s.start : end;
    if (s.isValid && !s.isCollapsed &&
        (boundary(source, s.start) != s.start || end != s.end)) {
      issue(t(
        'Hãy chọn trọn ký tự trước khi chèn biểu tượng.',
        'Select whole characters before inserting an emoji.',
      ));
      if (hadFocus) editor.requestFocus();
      return;
    }
    final result = source.replaceRange(start, end, value);
    text.value = TextEditingValue(
      text: result,
      selection: TextSelection.collapsed(
        offset: boundary(result, start + value.length),
      ),
    );
    draftChanged(result);
    editor.requestFocus();
  }

  Widget _emojiSheet(BuildContext ctx, Copy copy) {
    final groups = {
      copy('Cảm xúc', 'Faces'): {
        '🙂': copy('Mỉm cười', 'Smile'),
        '😂': copy('Cười ra nước mắt', 'Tears of joy'),
        '🥰': copy('Mặt cười với trái tim', 'Smiling face with hearts'),
        '🤔': copy('Suy nghĩ', 'Thinking'),
        '😮': copy('Ngạc nhiên', 'Surprised'),
        '😢': copy('Buồn', 'Sad'),
      },
      copy('Cử chỉ', 'Gestures'): {
        '👍': copy('Đồng ý', 'Thumbs up'),
        '👏': copy('Vỗ tay', 'Clapping hands'),
        '🙏': copy('Chắp tay', 'Folded hands'),
        '👋': copy('Vẫy tay', 'Waving hand'),
        '👌': copy('Được rồi', 'OK hand'),
        '🤝': copy('Bắt tay', 'Handshake'),
      },
      copy('Yêu thương và chúc mừng', 'Love and celebration'): {
        '❤️': copy('Trái tim đỏ', 'Red heart'),
        '💛': copy('Trái tim vàng', 'Yellow heart'),
        '🫶': copy('Tay tạo hình trái tim', 'Heart hands'),
        '🎉': copy('Pháo giấy', 'Party popper'),
        '🎂': copy('Bánh sinh nhật', 'Birthday cake'),
        '✨': copy('Lấp lánh', 'Sparkles'),
      },
      copy('Hằng ngày', 'Everyday'): {
        '☕': copy('Cà phê', 'Coffee'),
        '🌿': copy('Cành lá', 'Herb'),
        '🌸': copy('Hoa anh đào', 'Cherry blossom'),
        '☀️': copy('Mặt trời', 'Sun'),
        '🌙': copy('Trăng lưỡi liềm', 'Crescent moon'),
        '🔥': copy('Ngọn lửa', 'Fire'),
      },
    };
    void choose(String? glyph) {
      if (ctx.mounted && ModalRoute.of(ctx)?.isCurrent == true) {
        Navigator.pop(ctx, glyph);
      }
    }

    final theme = Theme.of(ctx);
    final style = TextButton.styleFrom(
      padding: const EdgeInsets.all(4),
      backgroundColor: theme.colorScheme.surfaceContainerHigh,
      foregroundColor: theme.colorScheme.onSurface,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
    );

    Widget button(String glyph, String label) => Tooltip(
      message: label,
      excludeFromSemantics: true,
      child: TextButton(
        autofocus: glyph == '🙂',
        style: style,
        onPressed: () => choose(glyph),
        child: FittedBox(
          fit: BoxFit.scaleDown,
          child: Text(
            glyph,
            semanticsLabel: label,
            style: const TextStyle(fontSize: 25),
          ),
        ),
      ),
    );

    Widget grid(Map<String, String> items) => LayoutBuilder(
      builder: (_, bounds) {
        // Six choices per category. Keep complete rows and 48 dp targets.
        final width = bounds.maxWidth;
        final columns = switch (width) {
          >= 308 => 6,
          >= 152 => 3,
          >= 100 => 2,
          _ => 1,
        };
        final cell = ((width - (columns - 1) * 4) / columns).floorToDouble();
        return Wrap(
          spacing: 4,
          runSpacing: 4,
          children: [
            for (final item in items.entries)
              SizedBox(
                width: cell,
                height: 48,
                child: button(item.key, item.value),
              ),
          ],
        );
      },
    );

    return SafeArea(
      top: false,
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(12, 8, 12, 16),
        child: FocusTraversalGroup(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(copy.action('emoji'), style: theme.textTheme.titleLarge),
                  TextButton(
                    onPressed: () => choose(null),
                    child: Text(copy.cancel),
                  ),
                ],
              ),
              for (final group in groups.entries) ...[
                Padding(
                  padding: const EdgeInsets.fromLTRB(4, 10, 4, 6),
                  child: Semantics(
                    header: true,
                    child: Text(group.key, style: theme.textTheme.labelLarge),
                  ),
                ),
                grid(group.value),
              ],
            ],
          ),
        ),
      ),
    );
  }

  static final _presses = Expando<_VoicePress>();
  static final _prompt = Expando<_VoicePrompt>();

  void _paintVoice() {
    // A provider can retire its view while a gesture is being handled.
    if (!mounted) return;
    try {
      redraw();
    } catch (_) {
      // No further admission callbacks during local cleanup.
    }
  }

  void _lockVoice(msg.Voice voice, Object id) {
    if (!_ownsRecording(voice, id)) return;
    final origin = _origins[id]!;
    if (origin.latching) return;
    origin.latching = true;
    try {
      voice.swipeUp();
      if (!_ownsRecording(voice, id)) return;
      if (voice.state != msg.Recording.locked) {
        endVoice(cancel: true, expected: id);
        return;
      }
      redraw();
    } catch (_) {
      if (_ownsRecording(voice, id)) endVoice(cancel: true, expected: id);
    } finally {
      origin.latching = false;
    }
  }

  bool _stopPermission({int? expected}) {
    final pending = _prompt[this];
    if (pending == null ||
        expected != null && pending.token != expected) return false;
    _prompt[this] = null;
    pending.retire();
    if (pending.token == voiceRun) ++voiceRun;
    if (identical(_presses[this], pending.press)) _presses[this] = null;
    return true;
  }
  static final _origins = Expando<_VoiceOrigin>();

  bool _ownsRecording(msg.Voice? voice, Object? id) {
    if (!mounted || id == null || voice == null) return false;
    final source = _origins[id];
    return source != null && identical(source.screen, this) &&
        source.room == room && source.turn == turn &&
        identical(source.voice, voice) &&
        identical(widget.boot?.client.base.chat.messages.voice, voice) &&
        identical(id, voice.recordingId);
  }

  Future<void> beginVoice({bool latch = false}) =>
      _beginVoice(latch, null);

  Future<void> _beginVoice(bool latch, _VoicePress? press) async {
    if (!mounted || demo || recording || busy) return;
    final earlier = _prompt[this];
    if (earlier != null) {
      if (earlier.token == voiceRun) return;
      _stopPermission(expected: earlier.token);
    }
    if (press != null &&
        (!identical(_presses[this], press) || press.run != null)) return;
    if (press == null) _presses[this] = null;
    final roomAtStart = room;
    final turnAtStart = turn;
    final voice = widget.boot?.client.base.chat.messages.voice;
    if (voice == null || voice.recordingId != null ||
        press != null && !identical(voice, press.voice)) return;
    final token = ++voiceRun;
    press?.run = token;
    final pending = _VoicePrompt(token, press);
    _prompt[this] = pending;
    Object? acquired;
    bool published = false;
    bool pendingHere() =>
        mounted && room == roomAtStart && turn == turnAtStart &&
        identical(_prompt[this], pending) && token == voiceRun &&
        (press == null || identical(_presses[this], press));
    bool admitted() =>
        (published || pendingHere()) &&
        mounted && valid(turnAtStart) && !demo && room == roomAtStart &&
        active?.canWrite == true &&
        identical(widget.boot?.client.base.chat.messages.voice, voice) &&
        room == roomAtStart && turn == turnAtStart &&
        (published || pendingHere());
    bool current() => pendingHere() && admitted() && pendingHere();
    try {
      if (!current()) return;
      final allowed = await Future.any<bool>([
        pending.retired.future,
        api.microphone(),
      ]);
      if (!current()) return;
      void interrupted() {
        // A room-policy cut can occur inside the adapter during a rebuild.
        if (!mounted || room != roomAtStart || turn != turnAtStart ||
            !identical(widget.boot?.client.base.chat.messages.voice, voice) ||
            voice.recordingId != null || (!recording && token != voiceRun)) {
          return;
        }
        ++voiceRun;
        if (identical(_presses[this], press)) _presses[this] = null;
        recording = false;
        scheduleMicrotask(() {
          if (mounted && room == roomAtStart && turn == turnAtStart) _paintVoice();
        });
      }
      if (!voice.start(allowed, interrupted: interrupted, admitted: admitted)) {
        if (!current()) return;
        issue(
          t(
            'Hãy cấp quyền micro trong Cài đặt hệ thống.',
            'Allow microphone access in system settings.',
          ),
        );
        return;
      }
      final started = voice.recordingId;
      acquired = started;
      if (started == null || !current() || !identical(started, voice.recordingId)) {
        if (started != null && identical(voice.recordingId, started)) voice.cancel();
        return;
      }
      _origins[started] = _VoiceOrigin(this, turnAtStart, roomAtStart, voice);
      press?.recording = started;
      recording = true;
      published = true;
      _prompt[this] = null;
      pending.retire();
      if (latch || press?.lockRequested == true) {
        _lockVoice(voice, started);
      } else {
        redraw();
      }
    } catch (_) {
      if (acquired != null && identical(voice.recordingId, acquired)) {
        try {
          voice.cancel();
        } catch (_) {
          // The matching identity was invalidated before discard.
        }
      }
      if (pendingHere()) _paintVoice();
    } finally {
      if (identical(_prompt[this], pending)) _prompt[this] = null;
      pending.retire();
      if (!published && press != null && identical(_presses[this], press)) {
        _presses[this] = null;
        scheduleMicrotask(_paintVoice);
      }
    }
  }

  void endVoice({bool cancel = false, bool send = false, Object? expected}) {
    if (!mounted) return;
    if (expected == null && _stopPermission()) {
      _paintVoice();
      return;
    }
    final v = widget.boot?.client.base.chat.messages.voice;
    if (v == null) return;
    final id = v.recordingId;
    if (expected != null && !identical(expected, id)) return;
    if (!_ownsRecording(v, id)) return;
    final run = ++voiceRun;
    final endingRoom = room, endingTurn = turn;
    bool stillOwns() => run == voiceRun && _ownsRecording(v, id);
    try {
      final stop = cancel || _origins[id!]?.latching == true ||
          !live || demo || active?.canWrite != true;
      if (!stillOwns()) return;
      if (stop) {
        v.cancel();
      } else if (send) {
        v.sendVoice();
      } else {
        v.release();
      }
    } catch (_) {
      if (stillOwns()) {
        try {
          v.cancel();
        } catch (_) {
          // Voice resets the matching turn before the native discard.
        }
      }
    } finally {
      if (mounted && turn == endingTurn && room == endingRoom && run == voiceRun &&
          identical(widget.boot?.client.base.chat.messages.voice, v) &&
          (v.recordingId == null || stillOwns())) {
        recording = v.state != msg.Recording.idle;
        _paintVoice();
      }
    }
  }

  bool _unknownSender(RowView r) =>
      live &&
      !demo &&
      room == r.id &&
      r.kind == 'direct' &&
      chat.inbox.rows.any(
        (row) =>
            row.id == r.id &&
            row.kind == r.kind &&
            row.revision == r.revision &&
            row.stranger == true,
      );

  Future<void> _unknownSenderAction(RowView r, {required bool block}) async {
    if (busy || !_unknownSender(r)) return;
    final n = turn;
    final owner = chat;
    final epoch = owner.session.epoch;
    bool current() =>
        live && valid(n) && identical(chat, owner) && owner.session.epoch == epoch;
    bool eligible() => current() && _unknownSender(r);
    final answer = await ask(r.title, {
      'accept': block ? t('Chặn', 'Block') : t('Thêm danh bạ', 'Add contact'),
    }, danger: block);
    if (answer != 'accept' || !eligible()) return;
    await work(() async {
      if (!eligible()) return false;
      final bool success;
      if (block) {
        success = await api.setBlock(r.id, true);
      } else {
        final profile = await chat.profile.viewProfile(r.id);
        if (!eligible()) return false;
        final qr = profile?['qr'];
        if (qr is! String || qr.trim().isEmpty) return false;
        final resolved = await chat.contacts.lookup('qr', qr, api.operation());
        if (!eligible() || resolved?['qr'] != qr) return false;
        final peer = resolved?['profile_ref'];
        if (peer is! String || peer.trim().isEmpty) return false;
        final verified = await chat.profile.viewProfile(r.id);
        if (!eligible() || verified?['qr'] != qr) return false;
        success = await chat.contacts.addContact(
          peer, 'qr', qr, null, 0, api.operation(),
        );
      }
      if (success && current()) await chat.inbox.loadInbox();
      return success;
    });
  }

  Widget composer(RowView r) {
    final v = widget.boot?.client.base.chat.messages.voice;
    final selected = v?.recordingId;
    final viewTurn = turn, viewRoom = room;
    final lastPress = _presses[this];
    if (lastPress != null &&
        (lastPress.turn != viewTurn || lastPress.room != viewRoom ||
         !identical(lastPress.voice, v) ||
         lastPress.run != null && lastPress.run != voiceRun)) {
      _presses[this] = null;
    }
    final press = _presses[this] ??= _VoicePress(viewTurn, viewRoom, v);
    bool sameView() => mounted && room == viewRoom && viewRoom == r.id &&
        turn == viewTurn &&
        identical(widget.boot?.client.base.chat.messages.voice, v);
    bool held() => sameView() && identical(_presses[this], press) &&
        press.run != null && press.run == voiceRun &&
        identical(press.recording, v?.recordingId) &&
        (press.recording == null || _ownsRecording(v, press.recording));
    void finishPress({bool cancel = false}) {
      if (!identical(_presses[this], press) || press.run == null) return;
      final validPress = held();
      _presses[this] = null;
      if (press.recording == null) {
        // The prompt has not returned. Retire only this gesture.
        _stopPermission(expected: press.run);
        _paintVoice();
        return;
      }
      if (!validPress) return;
      endVoice(
        cancel: cancel ||
            press.lockRequested && v?.state == msg.Recording.holding,
        expected: press.recording,
      );
    }
    void detachPress() {
      // Losing the actual recognizer (e.g. while showing room info)
      // cannot count as release-to-send. Offstage keeps the state alive.
      if (!identical(_presses[this], press)) return;
      _presses[this] = null;
      if (press.run == null) return;
      _stopPermission(expected: press.run);
      final id = press.recording;
      if (id != null && v != null && identical(v.recordingId, id) &&
          v.state == msg.Recording.holding) {
        try {
          v.cancel();
        } catch (_) {
          // Voice clears its ID before any native cleanup.
        }
      }
      scheduleMicrotask(_paintVoice);
    }
    bool ownsVoice() => sameView() && _ownsRecording(v, selected);
    void control(void Function() run) {
      if (!ownsVoice()) return;
      try {
        if (!live || demo || active?.canWrite != true) {
          if (ownsVoice()) endVoice(cancel: true, expected: selected);
          return;
        }
        if (!ownsVoice()) return;
        run();
      } catch (_) {
        if (ownsVoice()) endVoice(cancel: true, expected: selected);
        return;
      }
      if (ownsVoice()) _paintVoice();
    }

    Widget voiceControls(List<Widget> children) {
      final media = MediaQuery.of(context);
      final visible = media.size.height - media.viewInsets.vertical;
      return ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: (visible * .42).clamp(0.0, media.size.height),
        ),
        child: SingleChildScrollView(
          primary: false,
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          child: Wrap(
            alignment: WrapAlignment.center,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: children,
          ),
        ),
      );
    }

    String voiceTime(Duration position) {
      final seconds = (position.inSeconds % 60).toString().padLeft(2, '0');
      final millis = (position.inMilliseconds % 1000).toString().padLeft(3, '0');
      return '${position.inMinutes}:$seconds.$millis';
    }

    Widget voiceMeter(msg.Voice v) {
      bool running() => ownsVoice() &&
          (v.state == msg.Recording.holding || v.state == msg.Recording.locked);
      // Only this readout repaints. The stream stops on loss of ownership,
      // and StreamBuilder drops its subscription when removed or hidden.
      return StreamBuilder<int>(
        key: ValueKey(('voice-meter', selected)),
        stream: TickerMode.valuesOf(context).enabled && running()
            ? Stream<int>.periodic(const Duration(milliseconds: 200), (n) => n)
                .takeWhile((_) => running())
            : null,
        builder: (context, _) {
          if (!ownsVoice()) return const SizedBox.shrink();
          final label = v.hasMeasuredDuration
              ? t('Thời lượng', 'Duration')
              : t('Thời lượng ước tính', 'Estimated duration');
          return Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text('$label ${voiceTime(v.timelineDuration)}'),
              if (v.wave.isNotEmpty)
                Semantics(
                  label: t('Sóng âm gần đây', 'Recent waveform'),
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      for (final level in v.wave.skip(
                        v.wave.length > 48 ? v.wave.length - 48 : 0,
                      ))
                        Flexible(
                          child: Container(
                            width: 3,
                            height: 2 + 22 * level.abs().clamp(0.0, 1.0),
                            margin: const EdgeInsets.symmetric(horizontal: 1),
                            color: colors.primary,
                          ),
                        ),
                    ],
                  ),
                ),
            ],
          );
        },
      );
    }

    Widget reviewSeek(msg.Voice v) {
      final duration = v.timelineDuration;
      if (duration <= Duration.zero) {
        return Text(
          t('Chưa có thời lượng để tua.', 'Duration unavailable for seeking.'),
        );
      }
      final end = duration.inMicroseconds.toDouble();
      Duration at(double value) => Duration(microseconds: value.round());
      String label(Duration target) =>
          '${t('Tua đến', 'Seek to')} ${voiceTime(target)}';
      // reviewPosition is the last requested position, not a playback clock.
      // Drag locally and issue a single absolute seek at release.
      Duration? preview;
      return StatefulBuilder(
        key: ObjectKey(selected),
        builder: (context, update) {
          final target = preview ?? v.reviewPosition;
          return Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ExcludeSemantics(child: Text(label(target))),
              Slider(
                min: 0,
                max: end,
                value: target.inMicroseconds.toDouble().clamp(0.0, end),
                label: voiceTime(target),
                semanticFormatterCallback: (value) =>
                    '${label(at(value))} / ${voiceTime(duration)}',
                onChanged: (value) {
                  if (context.mounted &&
                      ownsVoice() &&
                      v.state == msg.Recording.review) {
                    update(() => preview = at(value));
                  }
                },
                onChangeEnd: (value) {
                  if (!context.mounted) return;
                  update(() => preview = null);
                  control(() {
                    if (v.state != msg.Recording.review ||
                        v.timelineDuration != duration) return;
                    final target = at(value);
                    v.seekReview(target - v.reviewPosition);
                  });
                },
              ),
            ],
          );
        },
      );
    }

    final previous = failed;
    final state = previous == null || demo ? null : chat.messages.statusFor(previous, room);
    final sendKey = switch (state) {
      msg.Stage.failed => 'failed',
      msg.Stage.accepted => 'accepted',
      msg.Stage.delivered => 'delivered',
      msg.Stage.read => 'seen',
      _ => 'sending',
    };
    final hasText = text.text.trim().isNotEmpty;
    final showQuote = line(quote);
    final validQuote = showQuote != null && !showQuote.removed;
    return Padding(
      padding: const EdgeInsets.fromLTRB(10, 4, 10, 10),
      child: Frost(
        radius: 29,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (_unknownSender(r))
              Wrap(
                spacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(t('Chưa kết bạn', 'Not in contacts')),
                  TextButton(
                    onPressed: busy ? null : () => _unknownSenderAction(r, block: false),
                    child: Text(t('Thêm danh bạ', 'Add contact')),
                  ),
                  TextButton(
                    onPressed: busy ? null : () => _unknownSenderAction(r, block: true),
                    child: Text(t('Chặn', 'Block')),
                  ),
                ],
              ),
            if (quote != null || editing != null)
              ListTile(
                dense: true,
                title: Text(t.action(editing == null ? 'reply' : 'edit')),
                subtitle: Text(
                  quote == null
                      ? ''
                      : validQuote
                      ? quotedText ?? ''
                      : t.deleted,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                trailing: icon(t.cancel, Icons.close, resetEdit),
              ),
            if (failed != null)
              Row(
                children: [
                  Expanded(
                    child: TextButton.icon(
                      onPressed: () {
                        if (previous != null && identical(failed, previous)) resend();
                      },
                      icon: const Icon(Icons.refresh),
                      label: Text(state == null ? t.retry : _receivedSend(state)
                        ? t.action(sendKey) : '${t.action(sendKey)} · ${t.retry}'),
                    ),
                  ),
                  icon(t.cancel, Icons.close, () {
                    if (previous == null || !live || demo || !identical(failed, previous)) return;
                    chat.messages.dismiss(previous);
                    failed = null;
                    failedBody = null;
                    redraw();
                  }),
                ],
              ),
            if (recording && v != null && ownsVoice())
              voiceControls(
                [
                  icon(
                    t.cancel,
                    Icons.delete_outline,
                    () => control(() => endVoice(cancel: true, expected: selected)),
                  ),
                  Text(
                    switch (v.state) {
                      msg.Recording.holding => t(
                        'Thả để gửi · Vuốt trái để hủy · Vuốt lên để khóa',
                        'Release to send · Slide left to cancel · Slide up to lock',
                      ),
                      msg.Recording.locked => t('Đang ghi âm', 'Recording'),
                      msg.Recording.paused => t('Đã tạm dừng', 'Paused'),
                      msg.Recording.review => t('Nghe lại', 'Review'),
                      msg.Recording.idle => '',
                    },
                    textAlign: TextAlign.center,
                  ),
                  voiceMeter(v),
                  icon(
                    t('Tạm dừng hoặc tiếp tục', 'Pause or resume'),
                    v.state == msg.Recording.locked ? Icons.pause : Icons.mic,
                    () {
                      control(() => v.togglePause());
                    },
                  ),
                  icon(t('Nghe lại', 'Listen'), Icons.play_arrow, () {
                    control(() => v.review());
                  }),
                  if (v.state == msg.Recording.review) ...[
                    reviewSeek(v),
                    icon(t('Tua lùi 5 giây', 'Seek back 5 seconds'), Icons.replay_5, () {
                      control(() => v.seekReview(const Duration(seconds: -5)));
                    }),
                    icon(t('Tua tới 5 giây', 'Seek forward 5 seconds'), Icons.forward_5, () {
                      control(() => v.seekReview(const Duration(seconds: 5)));
                    }),
                    for (final rate in const [1.0, 1.5, 2.0])
                      ChoiceChip(
                        label: Text(
                          '${rate == 1.5 ? '1.5' : rate.toInt()}x',
                          semanticsLabel: t('Tốc độ phát $rate lần', 'Playback speed $rate times'),
                        ),
                        selected: v.reviewRate == rate,
                        onSelected: (_) {
                          control(() => v.setReviewRate(rate));
                        },
                      ),
                  ],
                  icon(
                    t('Gửi', 'Send'),
                    Icons.send,
                    () => control(() => endVoice(send: true, expected: selected)),
                  ),
                ],
              ),
            Offstage(
              offstage: recording && v?.state != msg.Recording.holding,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.end,
                children: [
                  icon(
                    t('Đính kèm', 'Attach'),
                    Icons.add_circle_outline,
                    busy ? null : () => addItem(r),
                  ),
                  Expanded(
                    child: TextField(
                      focusNode: editor,
                      controller: text,
                      readOnly: busy || recording,
                      enableIMEPersonalizedLearning: false,
                      onChanged: draftChanged,
                      minLines: 1,
                      maxLines: 4,
                      keyboardType: TextInputType.multiline,
                      textInputAction: TextInputAction.newline,
                      decoration: InputDecoration(
                        hintText: t('Tin nhắn', 'Message'),
                        filled: false,
                        border: InputBorder.none,
                        focusedBorder: InputBorder.none,
                        contentPadding: const EdgeInsets.symmetric(
                          vertical: 14,
                          horizontal: 2,
                        ),
                      ),
                    ),
                  ),
                  icon(
                    t.action('emoji'),
                    Icons.sentiment_satisfied_alt_outlined,
                    emoji,
                  ),
                  if (hasText)
                    icon(
                      t('Gửi', 'Send'),
                      Icons.send_rounded,
                      busy ? null : send,
                    )
                  else
                    _VoiceRecognizer(
                      key: ObjectKey(press),
                      retired: detachPress,
                      child: GestureDetector(
                        onLongPressStart: (_) {
                          if (sameView()) _beginVoice(false, press);
                        },
                        onLongPressMoveUpdate: (d) {
                          if (!held()) return;
                          if (d.offsetFromOrigin.dx < -65) {
                            finishPress(cancel: true);
                          } else if (d.offsetFromOrigin.dy < -60 && !press.lockRequested) {
                            press.lockRequested = true;
                            final id = press.recording;
                            if (id != null && v != null) _lockVoice(v, id);
                          }
                        },
                        onLongPressEnd: (_) => finishPress(),
                        onLongPressCancel: () => finishPress(cancel: true),
                        child: icon(
                          t('Giữ để ghi âm', 'Hold to record'),
                          Icons.mic_none_rounded,
                          () {
                            if (sameView() && identical(_presses[this], press) &&
                                press.run == null && v?.recordingId == null) {
                              _beginVoice(true, press);
                            }
                          },
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

final class _VoiceRecognizer extends StatefulWidget {
  const _VoiceRecognizer({
    required super.key,
    required this.retired,
    required this.child,
  });

  final VoidCallback retired;
  final Widget child;

  @override
  State<_VoiceRecognizer> createState() => _VoiceRecognizerState();
}

final class _VoiceRecognizerState extends State<_VoiceRecognizer> {
  @override
  Widget build(BuildContext context) => widget.child;

  @override
  void dispose() {
    try {
      widget.retired();
    } finally {
      super.dispose();
    }
  }
}

final class _VoicePrompt {
  _VoicePrompt(this.token, this.press);
  final int token;
  final _VoicePress? press;
  final retired = Completer<bool>();

  void retire() {
    if (!retired.isCompleted) retired.complete(false);
  }
}

// A rebuilt composer cannot adopt another room's review controls.
final class _VoiceOrigin {
  _VoiceOrigin(this.screen, this.turn, this.room, this.voice);
  final HomeState screen;
  final int turn;
  final String room;
  final msg.Voice voice;
  bool latching = false;
}

// Identity survives rebuilds while one recognizer owns this gesture.
final class _VoicePress {
  _VoicePress(this.turn, this.room, this.voice);
  final int turn;
  final String room;
  final msg.Voice? voice;
  int? run;
  Object? recording;
  bool lockRequested = false;
}
