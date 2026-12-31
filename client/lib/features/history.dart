part of 'pane.dart';

String _elapsed(int seconds) {
  String two(int v) => v.toString().padLeft(2, '0');
  return '${seconds >= 3600 ? '${seconds ~/ 3600}:' : ''}${two(seconds ~/ 60 % 60)}:${two(seconds % 60)}';
}

class _History extends _Panel {
  late final _query = field();
  bool _missed = false, _select = false, _loaded = false;
  String? _detail;
  final _ids = <String>{};
  CallLog get log => client.calls.log;
  @override
  void release() {
    _detail = null;
    _ids.clear();
    _select = false;
    _loaded = false;
  }

  @override
  Future<void> load() async {
    release();
    check(await log.load());
    _loaded = true;
  }

  Future<void> _more() async {
    final loaded = await log.load(more: true);
    if (live && !loaded)
      feedback(
        t(
          'Không nhận thêm bản ghi. Tải lại để kiểm tra.',
          'No more records received. Reload to check.',
        ),
      );
  }

  @override
  bool get nested => _detail != null;
  @override
  bool popLocal() {
    if (!_select && _detail == null) return false;
    change(() {
      _select = false;
      _ids.clear();
      _detail = null;
    });
    return true;
  }

  void _toggle(String id) {
    change(() {
      _select = true;
      if (!_ids.remove(id) && _ids.length < 500) _ids.add(id);
    });
  }

  Future<void> _remove(
    List<String> ids, {
    bool both = false,
    bool all = false,
  }) async {
    if (!all &&
        ids.any(
          (id) => log.details(id) == null || both && log.details(id)!.group,
        ))
      throw FeatureIssue.denied;
    release();
    check(await log.remove(ids, operation(), all: all, both: both));
    client.base.chat.invalidate();
    await load();
    feedback(t('Đã xác nhận xóa lịch sử.', 'History removal confirmed.'));
  }

  Widget _delete(List<String> ids, {bool both = false, bool all = false}) {
    final label = all
        ? t('Xóa toàn bộ phía tôi', 'Clear all for me')
        : both
        ? t('Xóa hai phía', 'Delete for both')
        : t('Xóa phía tôi', 'Delete for me');
    return action(
      Icons.delete_outline,
      label,
      () => ask(
        '$label · ${all ? t('mọi cuộc gọi', 'all calls') : ids.length}? ${t('Áp dụng cả sự kiện trong chat.', 'Includes chat events.')}',
        () => act(() => _remove(ids, both: both, all: all)),
      ),
      danger: true,
    );
  }

  String _summary(HistoryItem i) {
    final status = switch (i.status) {
      'missed' => t('Nhỡ', 'Missed'),
      'declined' => t('Từ chối', 'Declined'),
      'cancelled' => t('Đã hủy', 'Cancelled'),
      'completed' => t('Đã kết thúc', 'Completed'),
      'unanswered' => t('Không trả lời', 'No answer'),
      'busy' => t('Máy bận', 'Busy'),
      _ => t('Không kết nối', 'Failed'),
    };
    final when = TimeOfDay.fromDateTime(i.at.toLocal()).format(context);
    return [
      when,
      i.group ? t('Gọi nhóm', 'Group call') : t('Gọi riêng', 'Private call'),
      i.direction == 'in' ? t('Đến', 'Incoming') : t('Đi', 'Outgoing'),
      i.mode == 'video' ? t('Video', 'Video') : t('Thoại', 'Audio'),
      status,
      if (i.seconds > 0) _elapsed(i.seconds),
    ].join(' · ');
  }

  List<Widget> _details(String id) {
    final i = log.details(id);
    if (i == null)
      return [
        hint(issue(FeatureIssue.denied)),
        action(Icons.arrow_back, t('Quay lại', 'Back'), back),
      ];
    return [
      box([
        heading(i.label),
        Text(MaterialLocalizations.of(context).formatFullDate(i.at.toLocal())),
        hint(_summary(i)),
        flow([
          action(
            Icons.call_outlined,
            t('Gọi lại', 'Call back'),
            () => go(i.group ? 'S17' : 'S16', i.room),
            main: true,
          ),
          action(
            Icons.chat_outlined,
            t('Mở chat', 'Open chat'),
            () => go('S08', i.room),
          ),
        ]),
      ]),
      flow([
        _delete([id]),
        if (!i.group) _delete([id], both: true),
      ]),
      action(Icons.arrow_back, t('Về lịch sử', 'Back to history'), back),
    ];
  }

  String _empty(bool more) {
    if (more) {
      return t(
        'Chưa có kết quả trong các cuộc gọi đã tải. Tải thêm để tìm trong các cuộc gọi cũ hơn.',
        'No matches in loaded calls. Load more to search older calls.',
      );
    }
    if (_query.text.trim().isNotEmpty) {
      return _missed
          ? t('Không có cuộc gọi nhỡ phù hợp.', 'No matching missed calls.')
          : t('Không có cuộc gọi phù hợp.', 'No matching calls.');
    }
    return _missed
        ? t('Không có cuộc gọi nhỡ.', 'No missed calls.')
        : t('Chưa có cuộc gọi nào.', 'No calls yet.');
  }

  @override
  List<Widget> contents() {
    if (_detail case final id?) return _details(id);
    final days = demo
        ? _samples.days
        : log.byDay(search: _query.text, missed: _missed);
    final more = _loaded && log.hasMore;
    final filtered = _missed || _query.text.isNotEmpty;
    final today = DateTime.now();
    final yesterday = DateTime(today.year, today.month, today.day - 1);
    String dayLabel(DateTime day) {
      if (DateUtils.isSameDay(day, today)) return t('Hôm nay', 'Today');
      if (DateUtils.isSameDay(day, yesterday)) return t('Hôm qua', 'Yesterday');
      return MaterialLocalizations.of(context).formatFullDate(day);
    }

    return [
      input(
        _query,
        t('Tìm cuộc gọi', 'Search calls'),
        changed: (_) => change(() {
          _ids.clear();
        }),
      ),
      flow([
        options(
          {false: t('Tất cả', 'All'), true: t('Gọi nhỡ', 'Missed')},
          _missed,
          (v) {
            _missed = v;
            _ids.clear();
          },
        ),
        if (filtered)
          action(
            Icons.clear,
            _missed
                ? t('Bỏ bộ lọc', 'Clear filters')
                : t('Xóa tìm kiếm', 'Clear search'),
            () => change(() {
              _query.clear();
              _missed = false;
              _ids.clear();
              _select = false;
            }),
          ),
        action(
          _select ? Icons.close : Icons.checklist,
          _select ? t('Hủy', 'Cancel') : t('Chọn', 'Select'),
          () => change(() {
            _select = !_select;
            _ids.clear();
          }),
        ),
      ]),
      if (_select)
        flow([
          if (_ids.isNotEmpty) ...[
            Text('${_ids.length}/500'),
            _delete(_ids.toList()),
            if (_ids.every((id) => log.details(id)?.group == false))
              _delete(_ids.toList(), both: true),
          ] else if (days.isNotEmpty && !_missed && _query.text.isEmpty)
            _delete([], all: true),
        ]),
      if (days.isEmpty && _loaded && !busy)
        Semantics(liveRegion: true, child: hint(_empty(more)))
      else if (filtered && more && days.isNotEmpty)
        hint(t('Chỉ lọc các cuộc gọi đã tải.', 'Filtering loaded calls only.')),
      for (final d in days.entries) ...[
        heading(dayLabel(d.key)),
        for (final i in d.value)
          row(
            i.group
                ? Icons.groups_outlined
                : i.mode == 'video'
                ? Icons.videocam_outlined
                : i.direction == 'in'
                ? Icons.call_received
                : Icons.call_made,
            i.label,
            _summary(i),
            () => _select ? _toggle(i.call) : change(() => _detail = i.call),
            danger: i.status == 'missed',
            hold: () => _toggle(i.call),
            end: _select
                ? Checkbox(
                    value: _ids.contains(i.call),
                    onChanged: busy ? null : (_) => _toggle(i.call),
                  )
                : null,
          ),
      ],
      if (more)
        action(Icons.expand_more, t('Tải thêm', 'Load more'), () => act(_more)),
    ];
  }
}
