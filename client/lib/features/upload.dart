part of 'pane.dart';

String _bytes(int n) => n >= 1000000000
    ? '${(n / 1000000000).toStringAsFixed(2)} GB'
    : n >= 1000000
    ? '${(n / 1000000).toStringAsFixed(1)} MB'
    : n >= 1000
    ? '${(n / 1000).toStringAsFixed(1)} kB'
    : '$n B';

class _Upload extends _Panel {
  final List<LocalAsset> _items = [];
  final Map<String, Editor> _editors = {};
  final Map<String, Set<String>> _steps = {};
  final Map<String, Quality> _quality = {};
  Destination? _target;
  Usage? _usage;
  int _selected = 0;
  bool _separate = false, _ack = false, _sending = false;
  String? _operation;
  List<Selection>? _frozen;
  AttachmentPort? get bridge => port<AttachmentPort>();
  @override
  Future<void> load() async {
    _usage = null;
    if (_operation == null) _target = null;
    final usage = await client.base.media.quota.usage();
    if (!live) return;
    if (usage != null && usage.limit >= 0 && usage.used >= 0 && usage.held >= 0)
      _usage = usage;
    if (_operation != null) return;
    if (room.isEmpty || bridge == null) throw FeatureIssue.unavailable;
    final target = require(await bridge!.destination(session, room));
    if (target.id != room || target.version < 1 || target.title.isEmpty)
      throw FeatureIssue.denied;
    _target = target;
  }

  void _free(String handle) {
    if (handle.isNotEmpty) client.base.media.port.release(handle);
  }

  void _remove(LocalAsset a) {
    _items.remove(a);
    _quality.remove(a.handle);
    _editors.remove(a.handle)?.clear();
    for (final step in _steps.remove(a.handle) ?? <String>{}) {
      _free(step);
    }
    _free(a.handle);
    _selected = 0;
    _ack = false;
  }

  void _discard() {
    _operation = null;
    _frozen = null;
    _ack = false;
    for (final a in _items.toList()) {
      _remove(a);
    }
  }

  @override
  void release() {
    try {
      if (busy) client.base.media.cancel();
    } finally {
      _discard();
      _target = null;
      _usage = null;
    }
  }

  Future<void> _pick(String source) async {
    final target = require(_target), ui = require(bridge);
    final media = client.base.media;
    final turn = media.bindTurn();
    bool current() => live && turn() && identical(client.base.media, media) &&
        _target == target && target.id == room;
    if (!current()) throw FeatureIssue.denied;
    List<LocalAsset> picked;
    if (source == 'image' || source == 'video') {
      final handle = await media.capture(source == 'video');
      if (handle == null || handle.isEmpty) return;
      var taken = false;
      try {
        if (!current()) return;
        final a = await ui.describe(session, handle);
        if (!current()) return;
        if (a == null || a.handle != handle || a.kind != source) {
          throw FeatureIssue.unsupported;
        }
        picked = [a];
        taken = true;
      } finally {
        if (!taken && !_items.any((item) => item.handle == handle)) {
          media.port.release(handle);
        }
      }
    } else {
      picked = List<LocalAsset>.unmodifiable(await ui.pick(session, room, source));
    }
    final seen = _items.map((a) => a.handle).toSet();
    final ok =
        current() &&
        picked.every(
          (a) =>
              a.handle.isNotEmpty &&
              seen.add(a.handle) &&
              target.kinds.contains(a.kind) &&
              a.bytes > 0 &&
              (a.kind != 'video' || a.height > 0),
        ) && current();
    if (!ok) {
      for (final h in picked.map((a) => a.handle).toSet()) {
        if (!_items.any((a) => a.handle == h)) media.port.release(h);
      }
      throw FeatureIssue.denied;
    }
    for (final a in picked) {
      _items.add(a);
      _selected = _items.length - 1;
      _quality[a.handle] = a.kind == 'video' ? Quality.full : Quality.standard;
      if (a.kind == 'image') _editors[a.handle] = Editor(a.handle);
    }
    _ack = false;
  }

  Future<void> _edit(LocalAsset file, Tool tool) async {
    final editor = require(_editors[file.handle]), media = client.base.media;
    final turn = media.bindTurn();
    final adapter = require(bridge);
    bool current() => live && turn() && _items.contains(file) &&
        identical(_editors[file.handle], editor) && identical(client.base.media, media);
    if (!current()) return;
    final token = await adapter.edit(session, file, tool, editor.preview());
    if (token == null || token.isEmpty) return;
    if (_items.any((a) => a.handle == token) ||
        _steps.values.any((steps) => steps.contains(token))) throw FeatureIssue.denied;
    if (!current()) {
      media.port.release(token);
      return;
    }
    (_steps[file.handle] ??= <String>{}).add(token);
    editor.edit(Edit(tool, token));
  }

  bool get _original => _quality.containsValue(Quality.original);
  bool get _album =>
      _items.length > 1 &&
      _items.every((f) => f.kind == 'video' || f.kind == 'image');
  bool get _large => _items.any((f) => f.bytes > 2000000000);
  Future<void> _send() async {
    final target = require(_target);
    if (_large || _items.isEmpty || _original && !_ack)
      throw FeatureIssue.denied;
    final media = client.base.media;
    final turn = media.bindTurn();
    bool owns() => live && turn() && _target == target && identical(client.base.media, media);
    final current = require(await require(bridge).destination(session, room));
    if (!owns() || current.id != room ||
        current.version != target.version ||
        current.title != target.title ||
        _items.any((a) => !current.kinds.contains(a.kind)))
      throw FeatureIssue.denied;
    final pending = _frozen ?? List<Selection>.unmodifiable([
      for (final a in _items)
        require(
          media.prepare(
            a.handle,
            a.kind,
            quality: _quality[a.handle],
            height: a.height,
            acknowledged: _ack,
            editor: _editors[a.handle],
          ),
        ),
    ]);
    if (!owns()) throw FeatureIssue.denied;
    final id = _operation ?? operation();
    if (!owns()) throw FeatureIssue.denied;
    _frozen = pending;
    _operation = id;
    setState(() => _sending = true);
    try {
      final sent = await media.send(
        pending,
        room,
        target.version,
        id,
        separate: _separate,
      );
      if (!owns()) return;
      final accepted = sent
          .where(
            (a) =>
                a.receipt.isNotEmpty &&
                a.reference.isNotEmpty &&
                a.sequence > 0,
          )
          .map((a) => a.receipt)
          .toSet();
      if (accepted.length != _items.length || sent.length != _items.length) {
        feedback(
          '${t('Đã xác nhận', 'Confirmed')}: ${accepted.length}/${_items.length}. ${t('Thử lại dùng cùng mã gửi.', 'Retry uses the same submission ID.')}',
          failed: true,
        );
        return;
      }
      _discard();
      _usage = null;
      feedback(t('Đã nhận đủ biên nhận gửi.', 'All upload receipts received.'));
    } finally {
      if (live) _sending = false;
    }
  }

  @override
  Widget? get cancelBusy => _sending
      ? TextButton.icon(
          icon: const Icon(Icons.stop_circle_outlined),
          onPressed: () {
            if (live) {
              _invalidate(); // release() cancels the active transfer before cleanup.
            }
          },
          label: Text(t('Dừng phần chưa gửi', 'Stop unsent items')),
        )
      : null;
  bool get _dockActions {
    final media = MediaQuery.of(context);
    return media.size.height - media.viewInsets.vertical >= 520 &&
        media.textScaler.scale(16) <= 21;
  }

  @override
  Widget? get footer {
    if (!_dockActions ||
        _question != null ||
        busy ||
        (!demo && _items.isEmpty)) {
      return null;
    }
    final dest = demo ? _samples.team.name : _target?.title;
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 6, 16, 8),
      child: _actions(dest, _operation != null),
    );
  }

  Widget _actions(String? dest, bool locked) => flow([
    action(
      Icons.send_rounded,
      locked ? t('Thử gửi lại', 'Retry upload') : t('Gửi', 'Send'),
      dest == null || _large || _original && !_ack
          ? null
          : () => ask(
              '${t('Xác nhận gửi tới', 'Confirm sending to')} $dest?',
              () => act(_send),
            ),
      main: true,
    ),
    action(
      Icons.close,
      t('Hủy lựa chọn', 'Clear selection'),
      () => change(_discard),
    ),
  ]);

  String _sizeLabel(int bytes) {
    // Show exact bytes when two decimal places would mask the file limit.
    if (bytes != 2000000000 && (bytes - 2000000000).abs() <= 5000000) {
      return '${MaterialLocalizations.of(context).formatDecimal(bytes)} B';
    }
    final size = _bytes(bytes);
    return w.vi ? size.replaceFirst('.', ',') : size;
  }

  String _qualityLabel(Quality q) => switch (q) {
    Quality.standard => t('Tiêu chuẩn', 'Standard'),
    Quality.hd => 'HD',
    Quality.low => '480p',
    Quality.medium => '720p',
    Quality.full => '1080p',
    Quality.original => t('Nguyên bản', 'Original'),
  };

  Quality _displayQuality(LocalAsset file) =>
      _quality[file.handle] ??
      switch (file.kind) {
        'video' => Quality.full,
        'image' when demo => Quality.hd,
        _ => Quality.standard,
      };

  String _summary(LocalAsset file) {
    final type = switch (file.kind) {
      'image' => t('Ảnh', 'Photo'),
      'video' => 'Video',
      'voice' => t('Tin nhắn thoại', 'Voice message'),
      _ => t('Tệp', 'File'),
    };
    final quality = _displayQuality(file);
    final label = _qualityLabel(quality);
    return [
      type,
      _sizeLabel(file.bytes),
      if (file.bytes > 2000000000) t('Vượt 2 GB', 'Over 2 GB'),
      if (file.kind == 'video' && quality != Quality.original)
        t('Tối đa $label', 'Up to $label')
      else if (file.kind == 'image' || file.kind == 'video')
        label,
      if (file.kind == 'video' && file.height > 0)
        t('Nguồn ${file.height}p', '${file.height}p source'),
    ].join(' · ');
  }

  Widget _editor(LocalAsset file, int count) {
    final e = _editors[file.handle];
    final adapter = demo ? null : bridge;
    final edits = adapter == null ? const <Edit>[] : e?.preview() ?? const <Edit>[];
    final preview = demo
        ? _samples.art(colors)
        : adapter?.preview(session, file, edits);
    final tools = {
      Tool.crop: t('Cắt', 'Crop'),
      Tool.rotate: t('Xoay', 'Rotate'),
      Tool.flip: t('Lật', 'Flip'),
      Tool.draw: t('Vẽ', 'Draw'),
      Tool.text: t('Chữ', 'Text'),
      Tool.emoji: t('Emoji', 'Emoji'),
      Tool.blur: t('Làm mờ', 'Blur'),
      Tool.caption: t('Chú thích', 'Caption'),
    };
    return box([
      heading('${t('Tệp', 'File')} ${_selected + 1}/$count · ${file.label}'),
      if (preview != null)
        Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxHeight: (MediaQuery.sizeOf(context).height * .24).clamp(
                128.0,
                260.0,
              ),
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(16),
              child: AspectRatio(aspectRatio: 16 / 9, child: preview),
            ),
          ),
        )
      else
        hint(t('Chưa có bản xem trước.', 'Preview unavailable.')),
      if (file.kind == 'image' || file.kind == 'video')
        options(
          {
            for (final q in file.kind == 'image'
                ? const [Quality.standard, Quality.hd, Quality.original]
                : const [
                    Quality.low,
                    Quality.medium,
                    Quality.full,
                    Quality.original,
                  ])
              q: _qualityLabel(q),
          },
          _displayQuality(file),
          (q) {
            _quality[file.handle] = q;
            _ack = false;
          },
        ),
      if (file.kind == 'image') ...[
        if (edits.isNotEmpty)
          hint(
            t(
              '${edits.length} chỉnh sửa. Ảnh gốc không thay đổi.',
              '${edits.length} ${edits.length == 1 ? 'edit' : 'edits'}. The original photo is unchanged.',
            ),
          ),
        flow([
          for (final v in tools.entries)
            ActionChip(
              label: Text(v.value),
              onPressed: demo || busy
                  ? null
                  : () => act(() => _edit(file, v.key)),
            ),
        ]),
        flow([
          action(
            Icons.undo,
            t('Hoàn tác', 'Undo'),
            e == null || !e.canUndo ? null : () => change(e.undo),
          ),
          action(
            Icons.redo,
            t('Làm lại', 'Redo'),
            e == null || !e.canRedo
                ? null
                : () => change(e.redo),
          ),
        ]),
      ],
      action(
        Icons.close,
        t('Bỏ tệp', 'Remove file'),
        () => change(() => _remove(file)),
      ),
    ]);
  }

  @override
  List<Widget> contents() {
    final files = demo ? _samples.assets : _items;
    final u = demo ? _samples.usage : _usage;
    final dest = demo ? _samples.team.name : _target?.title;
    final locked = _operation != null;
    final total = _sizeLabel(files.fold<int>(0, (sum, file) => sum + file.bytes));
    return [
      if (dest != null) heading('${t('Gửi tới', 'Send to')}: $dest'),
      if (u != null)
        box([
          Text(
            '${t('Còn trống', 'Free')}: ${_bytes(u.free)} / ${_bytes(u.limit)}',
          ),
          LinearProgressIndicator(
            value: u.limit == 0 ? 1 : 1 - u.free / u.limit,
          ),
          hint(
            t(
              'Tối đa 2 GB mỗi tệp. Tự dọn tệp cũ trước, trừ Tin nhắn đã lưu.',
              '2 GB per file. Oldest files are cleared first, except Saved Messages.',
            ),
          ),
          if (u.free == 0)
            Text(t(
              'Dung lượng sẽ được kiểm tra khi gửi.',
              'Available space will be checked when you send.',
            )),
        ]),
      if (!locked)
        flow([
          for (final item in {
            'gallery': t('Thư viện', 'Gallery'),
            'files': t('Tệp', 'Files'),
            'image': t('Chụp ảnh', 'Camera'),
            'video': t('Quay video', 'Record video'),
          }.entries)
            action(
              switch (item.key) {
                'image' => Icons.camera_alt_outlined,
                'video' => Icons.videocam_outlined,
                'gallery' => Icons.photo_library_outlined,
                _ => Icons.attach_file,
              },
              item.value,
              dest == null ? null : () => act(() => _pick(item.key)),
            ),
        ]),
      if (files.isEmpty)
        hint(
          t(
            'Chưa chọn tệp. Ảnh chụp và video quay tại đây không tự lưu vào máy.',
            'No files selected. Captures are not saved to your device.',
          ),
        ),
      if (files.isNotEmpty) ...[
        heading(
          t(
            '${files.length} tệp · Tổng dung lượng gốc $total',
            '${files.length} ${files.length == 1 ? 'file' : 'files'} · Total original size $total',
          ),
        ),
        if (u == null) hint(t('Tối đa 2 GB mỗi tệp.', '2 GB per file.')),
      ],
      for (final (i, f) in files.indexed)
        Semantics(
          selected: i == _selected,
          child: row(
            switch (f.kind) {
              'image' => Icons.image_outlined,
              'video' => Icons.movie_outlined,
              'voice' => Icons.mic_none,
              _ => Icons.insert_drive_file_outlined,
            },
            f.label,
            _summary(f),
            locked ? null : () => change(() => _selected = i),
            danger: f.bytes > 2000000000,
            end: i == _selected ? const Icon(Icons.check_circle_outline) : null,
          ),
        ),
      if (files.isNotEmpty && !locked) _editor(files[_selected], files.length),
      if ((_album || demo) && !locked)
        options(
          {false: t('Album', 'Album'), true: t('Gửi riêng', 'Send separately')},
          _separate,
          (v) => _separate = v,
        ),
      if (_original && !locked)
        CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          value: _ack,
          title: Text(
            t(
              'Chát lượng cao sẽ ảnh hưởng đến tốc độ gửi file và xem file. Vì mỗi lần xem file đều phải tải về.',
              'Original quality can slow down sending and viewing. The file must be fetched each time you open it.',
            ),
          ),
          onChanged: busy ? null : (v) => change(() => _ack = v == true),
        ),
      if (_large)
        Text(
          t(
            'Có tệp vượt 2 GB. Bỏ tệp này trước khi gửi.',
            'A file exceeds 2 GB. Remove it before sending.',
          ),
          style: TextStyle(color: colors.error),
        ),
      if (files.isNotEmpty && !_dockActions) _actions(dest, locked),
      if (room.isNotEmpty || demo)
        action(
          Icons.collections_bookmark_outlined,
          t('Mở kho', 'Open shared items'),
          () => go('S12', room),
        ),
    ];
  }
}
