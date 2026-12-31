part of 'home.dart';

extension SearchPane on HomeState {
  void search(bool inRoom) {
    if (!live) return;
    resetPanel();
    panel = 'S10';
    local = inRoom;
    redraw();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (live && panel == 'S10') searchNode.requestFocus();
    });
  }

  bool Function() _searchGuard() {
    final generation = searchRun, session = turn, origin = room;
    final inRoom = local, text = query.text, date = day;
    final author = sender, kind = filter;
    return () => live && panel == 'S10' && searchRun == generation &&
        turn == session && room == origin && local == inRoom &&
        query.text == text && day == date && sender == author &&
        filter == kind;
  }

  Future<void> find() async {
    if (!live || panel != 'S10') return;
    if (demo) {
      issue(t.sample);
      return;
    }
    ++searchRun;
    final current = _searchGuard();
    looking = true;
    hits = null;
    problem = null;
    redraw();
    try {
      final result = await chat.history
          .search(
            query.text,
            sy.Filter(
              room: local ? room : null,
              sender: sender.isEmpty ? null : sender,
              day: day,
              kind: filter.isEmpty ? null : filter,
            ),
          )
          .timeout(const Duration(seconds: 18));
      if (current()) {
        hits = result;
        if (result == null) issue(t.denied);
      }
    } catch (_) {
      if (current()) issue();
    } finally {
      if (current()) {
        looking = false;
        redraw();
      }
    }
  }

  // A second jump can target the same ID while the first is still awaiting
  // layout. Keep only an identity token for each mounted home.
  static final _moves = Expando<Object>();

  bool Function() _beginMove() {
    final ticket = Object();
    _moves[this] = ticket;
    glow?.cancel();
    glow = null;
    if (highlight != null) {
      highlight = null;
      redraw();
    }
    return () => identical(_moves[this], ticket);
  }

  int _mountedGap(List<LineView> items, int target) {
    bool mountedAt(int i) => keys[items[i].id]?.currentContext?.mounted == true;
    // The list builds items[length - 1 - i]. A newer mounted neighbor means
    // the target is older, at a greater scroll offset.
    for (var d = 1; d < items.length; d++) {
      if (target + d < items.length && mountedAt(target + d)) return d;
      if (target >= d && mountedAt(target - d)) return -d;
    }
    return 0;
  }

  Future<bool> _revealLine(String id, bool Function() current) async {
    double? lower, upper, previous;
    var lastGap = 0, stalled = 0;
    var step = 0.0;
    for (var frame = 0; frame < 64; frame++) {
      await WidgetsBinding.instance.endOfFrame;
      if (!current()) return false;
      if (!scroll.hasClients || scroll.positions.length != 1) {
        if (++stalled >= 4) return false;
        continue;
      }
      final pos = scroll.position;
      if (!pos.hasPixels ||
          !pos.hasContentDimensions ||
          !pos.hasViewportDimension) {
        continue;
      }
      final view = pos.viewportDimension;
      final min = pos.minScrollExtent, max = pos.maxScrollExtent;
      if (view <= 0 || !view.isFinite || !min.isFinite || !max.isFinite) {
        return false;
      }

      final items = lines;
      final target = items.indexWhere((m) => m.id == id);
      if (target < 0) return false;
      final ctx = keys[id]?.currentContext;
      if (ctx != null && ctx.mounted) {
        await Scrollable.ensureVisible(ctx, alignment: .5);
        if (!current()) return false;
        await WidgetsBinding.instance.endOfFrame;
        if (!current()) return false;
        if (ctx.mounted && scroll.hasClients && line(id) != null) return true;
        continue;
      }

      final here = pos.pixels;
      if (!here.isFinite) return false;
      if (previous != null && (here - previous).abs() < .5) {
        if (++stalled >= 4) return false;
      } else {
        stalled = 0;
      }
      previous = here;
      final gap = _mountedGap(items, target);
      final average = (max - min + view) / items.length;
      final limit = ((max - min) / 16).clamp(view * 8, view * 128).toDouble();
      final double next;
      if (gap == 0) {
        // No message is mounted yet. Probe the estimated reverse-list rank.
        next = min + (items.length - target - .5) * average - view / 2;
      } else {
        if (gap > 0) {
          lower = here;
          if (upper != null && upper <= here) upper = null;
        } else {
          upper = here;
          if (lower != null && lower >= here) lower = null;
        }
        if (lower != null && upper != null) {
          // The estimate crossed the target. Bisect actual observed offsets.
          final span = upper - lower;
          if (span >= view / 2) {
            next = lower + span / 2;
          } else {
            // A narrower interval without a mounted target means layout
            // shifted. Discard stale bounds and move by half a viewport.
            lower = upper = null;
            lastGap = 0;
            next = here + gap.sign * view / 2;
          }
        } else {
          final estimate = (gap.abs() * average).clamp(view * .6, limit).toDouble();
          // Accelerate through unusually tall messages without a fixed stride.
          step = gap == lastGap
              ? (step * 2).clamp(estimate, limit).toDouble()
              : estimate;
          lastGap = gap;
          next = here + gap.sign * step;
        }
      }
      final delta = (next - here).clamp(-limit, limit).toDouble();
      final offset = (here + delta).clamp(min, max).toDouble();
      if ((offset - here).abs() >= .5) scroll.jumpTo(offset);
    }
    return false;
  }

  Future<void> jumpTo(String id, {String? target}) async {
    final oldRoom = room;
    final offset = scroll.positions.length == 1 && scroll.position.hasPixels
        ? scroll.offset
        : 0.0;
    final dest = target ?? room;
    final latest = _beginMove();
    if (target != null) await open(dest, fromSearch: true);
    if (!live || room != dest || !latest()) return;
    final n = turn;
    prior = offset;
    previousRoom = oldRoom;
    info = false;
    resetPanel();
    if (line(id) == null && !demo) {
      try {
        if (!await api.locate(dest, id) || !valid(n) || line(id) == null) {
          if (valid(n) && latest()) issue(t.denied);
          return;
        }
      } catch (_) {
        if (valid(n) && latest()) issue();
        return;
      }
    }
    if (line(id) == null) return;
    if (!latest() || !valid(n) || room != dest || panel.isNotEmpty) return;
    highlight = id;
    redraw();
    bool current() =>
        latest() &&
        valid(n) &&
        room == dest &&
        panel.isEmpty &&
        highlight == id;
    bool shown;
    try {
      shown = await _revealLine(id, current);
    } catch (_) {
      // The scrollable can detach during layout.
      shown = false;
    }
    if (!latest() || highlight != id) return;
    final report = current();
    if (!shown || !report) {
      highlight = null;
      if (report) {
        issue(t('Không tìm thấy vị trí tin', 'Message position unavailable'));
      } else {
        redraw();
      }
      return;
    }
    glow = Timer(const Duration(milliseconds: 1300), () {
      if (!latest()) return;
      glow = null;
      if (highlight != id) return;
      highlight = null;
      if (valid(n)) redraw();
    });
  }

  Future<void> restoreReading() async {
    final before = previousRoom, pos = prior;
    final latest = _beginMove();
    prior = null;
    previousRoom = null;
    if (before == null || before.isEmpty) {
      leaveRoom();
      redraw();
      return;
    }
    if (room != before) await open(before);
    if (!live || room != before || !latest()) return;
    final n = turn;
    await WidgetsBinding.instance.endOfFrame;
    if (!latest() || !valid(n) || room != before) return;
    if (live &&
        scroll.hasClients &&
        scroll.positions.length == 1 &&
        scroll.position.hasContentDimensions &&
        pos != null) {
      scroll.jumpTo(pos.clamp(0.0, scroll.position.maxScrollExtent));
    }
    redraw();
  }

  Widget searchPanel() {
    final data = hits;
    final current = _searchGuard();
    final word = sy.Folded(query.text.trim()).value;

    void queryChanged(String _) {
      ++searchRun;
      looking = false;
      hits = null;
      redraw();
    }

    Widget chip(
      String label,
      String value,
      String clearLabel,
      VoidCallback edit,
      VoidCallback clear,
    ) => InputChip(
      label: Text(
        value.isEmpty ? label : '$label · $value',
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      onPressed: edit,
      deleteButtonTooltipMessage: clearLabel,
      onDeleted: value.isEmpty
          ? null
          : () {
              if (!current()) return;
              clear();
              find();
            },
    );

    final controls = Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Row(
          children: [
            icon(t.back, Icons.arrow_back, back),
            Expanded(
              child: TextField(
                focusNode: searchNode,
                controller: query,
                textInputAction: TextInputAction.search,
                onChanged: queryChanged,
                onSubmitted: (_) => find(),
                decoration: InputDecoration(
                  hintText: local
                      ? t('Tìm trong cuộc trò chuyện', 'Search this chat')
                      : t.search,
                  suffixIcon: query.text.isEmpty
                      ? null
                      : icon(t('Xóa từ khóa', 'Clear search'), Icons.close, () {
                          if (!current()) return;
                          query.clear();
                          queryChanged('');
                          searchNode.requestFocus();
                        }),
                ),
              ),
            ),
            icon(t.search, Icons.search, find),
          ],
        ),
        Wrap(
          spacing: 6,
          children: [
            chip(
              t('Ngày', 'Date'),
              day == null
                  ? ''
                  : MaterialLocalizations.of(context).formatShortDate(day!),
              t('Bỏ lọc theo ngày', 'Clear date filter'),
              () async {
                final today = DateTime.now();
                final date = await showDatePicker(
                  context: context,
                  initialDate: day?.isAfter(today) == true ? null : day,
                  firstDate: DateTime(2000),
                  lastDate: today,
                );
                if (date != null && current()) {
                  day = date;
                  find();
                }
              },
              () => day = null,
            ),
            chip(
              t('Người gửi', 'Sender'),
              sender,
              t('Bỏ lọc theo người gửi', 'Clear sender filter'),
              () async {
                final v = await input(
                  t('Người gửi', 'Sender'),
                  initial: sender,
                );
                if (v != null && current()) {
                  sender = v;
                  find();
                }
              },
              () => sender = '',
            ),
            chip(
              t('Loại', 'Type'),
              filter.isEmpty ? '' : t.action(filter),
              t('Bỏ lọc theo loại', 'Clear type filter'),
              () async {
                final v = await ask(t('Loại', 'Type'), {
                  '': t('Tất cả', 'All'),
                  for (final k in [
                    'text',
                    'image',
                    'video',
                    'file',
                    'voice',
                    'location',
                    'contact',
                    'poll',
                  ])
                    k: t.action(k),
                });
                if (v != null && current()) {
                  filter = v;
                  find();
                }
              },
              () => filter = '',
            ),
            if (day != null || sender.isNotEmpty || filter.isNotEmpty)
              icon(
                t('Xóa tất cả bộ lọc', 'Clear all filters'),
                Icons.filter_alt_off,
                () {
                  if (!current()) return;
                  day = null;
                  sender = filter = '';
                  find();
                },
              ),
          ],
        ),
        if (looking) const LinearProgressIndicator(),
      ],
    );

    return LayoutBuilder(
      builder: (_, bounds) => Column(
        children: [
          ConstrainedBox(
            constraints: BoxConstraints(maxHeight: bounds.maxHeight * .5),
            child: SingleChildScrollView(child: controls),
          ),
          Expanded(
            child: data == null
              ? empty(
                  looking ? t('Đang tìm…', 'Searching…') : t.search,
                  Icons.manage_search,
                )
              : data.isEmpty
              ? empty(t('Không có kết quả', 'No results'), Icons.search_off)
              : _SearchResults(
                  key: ObjectKey(data),
                  builder: (selected, select) {
                    bool active() => current() && identical(hits, data);
                    if (!active()) return const SizedBox.shrink();
                    final visible = <sy.Hit>[
                      for (final h in data)
                        if (api.snippet(h)?.isNotEmpty == true) h,
                    ];
                    if (visible.isEmpty) {
                      return empty(t('Không có kết quả', 'No results'), Icons.search_off);
                    }
                    final index = visible.indexWhere((h) => identical(h, selected));
                    final ordinal = index < 0 ? 0 : index;
                    final focused = visible[ordinal];

                    void move(int direction) {
                      if (!active()) return;
                      var cursor = data.indexWhere((h) => identical(h, focused));
                      if (cursor < 0) return;
                      for (var i = 0; i < data.length; i++) {
                        final next = chat.history.jump(data, cursor, direction);
                        if (!active()) return;
                        if (next == null) break;
                        cursor = data.indexWhere((h) => identical(h, next));
                        if (cursor < 0) break;
                        if (api.snippet(next)?.isNotEmpty == true) {
                          if (active()) select(next);
                          return;
                        }
                      }
                      if (active()) select(null);
                    }

                    Widget row(sy.Hit h, {bool featured = false}) {
                      if (!active()) return const SizedBox.shrink();
                      final s = api.snippet(h);
                      if (s == null || s.isEmpty) return const SizedBox.shrink();
                      return ListTile(
                        selected: featured,
                        selectedColor: colors.onSecondaryContainer,
                        selectedTileColor: colors.secondaryContainer,
                        title: Text(
                          api.room(h.room)?.title ?? t.tabs[2],
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        subtitle: _searchSnippet(s, word),
                        onTap: () {
                          if (!active()) return;
                          final allowed = chat.history.jump([h], 0, 1);
                          if (!identical(allowed, h) ||
                              api.snippet(h)?.isNotEmpty != true) {
                            if (active()) {
                              select(null);
                              issue(t.denied);
                            }
                            return;
                          }
                          if (active()) jumpTo(h.id, target: h.room);
                        },
                      );
                    }

                    final position = ordinal + 1;
                    final total = visible.length;
                    final navigation = Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        icon(
                          t('Kết quả trước', 'Previous result'),
                          Icons.keyboard_arrow_up,
                          () => move(-1),
                        ),
                        Flexible(
                          child: Semantics(
                            liveRegion: true,
                            child: Text(
                              '$position / $total',
                              semanticsLabel: t(
                                'Kết quả $position trên $total',
                                'Result $position of $total',
                              ),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                        ),
                        icon(
                          t('Kết quả tiếp theo', 'Next result'),
                          Icons.keyboard_arrow_down,
                          () => move(1),
                        ),
                      ],
                    );
                    return LayoutBuilder(
                      builder: (context, space) {
                        // Let the arrows scroll with the hits if pinning them would cover the result.
                        final compact =
                            space.maxHeight <
                            96 + MediaQuery.textScalerOf(context).scale(24);
                        final list = ListView.builder(
                          key: ObjectKey(focused),
                          keyboardDismissBehavior:
                              ScrollViewKeyboardDismissBehavior.onDrag,
                          itemCount: total,
                          itemBuilder: (_, i) {
                            // Move the current hit to the top and skip its old slot.
                            if (i > 0) return row(visible[i <= ordinal ? i - 1 : i]);
                            final first = row(focused, featured: true);
                            return compact
                                ? Column(children: [navigation, first])
                                : first;
                          },
                        );
                        return compact
                            ? list
                            : Column(
                                children: [
                                  navigation,
                                  Expanded(child: list),
                                ],
                              );
                      },
                    );
                  },
                ),
          ),
        ],
      ),
    );
  }

  Widget _searchSnippet(String text, String word) {
    // Hit offsets address the original field. Only the visible slice is local.
    final folded = word.isEmpty ? null : sy.Folded(text);
    final at = folded?.value.indexOf(word) ?? -1;
    if (folded == null || at < 0) {
      return Text(text, maxLines: 2, overflow: TextOverflow.ellipsis);
    }
    var start = folded.start[at], end = folded.end[at + word.length - 1];
    var offset = 0;
    for (final cluster in text.characters) {
      final next = offset + cluster.length;
      if (offset < start && start < next) start = offset;
      if (next >= end) {
        end = next;
        break;
      }
      offset = next;
    }
    final match = TextSpan(
      text: text.substring(start, end),
      style: TextStyle(
        color: colors.onPrimaryContainer,
        backgroundColor: colors.primaryContainer,
        fontWeight: FontWeight.bold,
      ),
    );
    final before = text.substring(0, start).characters.toList(growable: false);
    final after = text.substring(end).characters.toList(growable: false);

    return LayoutBuilder(
      builder: (ctx, bounds) {
        final style = DefaultTextStyle.of(ctx).style;
        final scale = MediaQuery.textScalerOf(ctx);
        final direction = Directionality.of(ctx);
        TextSpan window(int radius) => TextSpan(
          style: style,
          children: [
            if (radius > 0 && before.isNotEmpty)
              TextSpan(
                text: before.length > radius
                    ? '…${before.skip(before.length - radius).join()}'
                    : before.join(),
              ),
            match,
            if (radius > 0 && after.isNotEmpty)
              TextSpan(
                text: after.length > radius
                    ? '${after.take(radius).join()}…'
                    : after.join(),
              ),
          ],
        );

        // Try the full snippet first. If it wraps past two lines, trim
        // context on whole characters while always retaining the match.
        final measure = TextPainter(
          textDirection: direction,
          textScaler: scale,
          maxLines: 2,
        );
        var lo = 0;
        var hi = before.length > after.length ? before.length : after.length;
        var radius = hi;
        var visible = window(0);
        try {
          while (lo < hi) {
            final span = window(radius);
            measure.text = span;
            measure.layout(maxWidth: bounds.maxWidth);
            if (measure.didExceedMaxLines) {
              hi = radius - 1;
            } else {
              visible = span;
              lo = radius;
            }
            radius = (lo + hi + 1) ~/ 2;
          }
        } finally {
          measure.dispose();
        }
        // A long match can occupy more than two lines on its own.
        return RichText(
          text: visible,
          textDirection: direction,
          textScaler: scale,
        );
      },
    );
  }
}

class _SearchResults extends StatefulWidget {
  const _SearchResults({required super.key, required this.builder});

  final Widget Function(sy.Hit?, void Function(sy.Hit?)) builder;

  @override
  State<_SearchResults> createState() => _SearchResultsState();
}

class _SearchResultsState extends State<_SearchResults> {
  sy.Hit? selected;

  @override
  Widget build(BuildContext context) => widget.builder(selected, (hit) {
    if (mounted) setState(() => selected = hit);
  });
}
