import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/foundation.dart' as platform
    show kIsWeb, defaultTargetPlatform, TargetPlatform;
import 'package:flutter/services.dart';

import '../calls/controller.dart';
import '../calls/history.dart';
import '../chat/m4.dart';
import '../chat/session.dart';
import '../groups/controller.dart';
import '../media/controller.dart';
import '../media/viewer.dart';
import '../quota/controller.dart';
import '../rooms/controller.dart';
import '../shell/labels.dart' as copy;
import '../sync/cursor.dart' show Folded;
import 'feature_scope.dart' show FeatureResolver;

part 'ports.dart';
part 'contacts.dart';
part 'upload.dart';
part 'library.dart';
part 'groups.dart';
part 'history.dart';
part 'calls.dart';
part 'illustrations.dart';

/// The shell owns the route and removes this subtree on lock. The key also
/// separates account, room, session epoch and illustration lifetimes.
class FeaturePane extends StatefulWidget {
  const FeaturePane({
    super.key,
    required this.screen,
    required this.vi,
    required this.room,
    required this.client,
    required this.illustration,
    required this.go,
    required this.back,
  });
  final String screen, room;
  final bool vi, illustration;
  final M4Client? client;
  final void Function(String screen, String room) go;
  final VoidCallback back;
  @override
  State<FeaturePane> createState() => _Host();
}

String _title(String code, bool vi) {
  String t(String a, String b) => vi ? a : b;
  return switch (code) {
    'S06' => t('Danh bạ', 'Contacts'),
    'S11' => t('Gửi tệp', 'Send files'),
    'S12' => t('Kho hội thoại', 'Shared items'),
    'S13' => t('Nhóm', 'Groups'),
    'S14' => t('Thông tin nhóm', 'Group info'),
    'S15' => t('Cuộc gọi', 'Calls'),
    'S16' => t('Cuộc gọi riêng', 'Private call'),
    'S17' => t('Cuộc gọi nhóm', 'Group call'),
    _ => '',
  };
}

class _Host extends State<FeaturePane> {
  int _retry = 0;
  @override
  Widget build(BuildContext context) {
    final w = widget, client = w.client;
    String t(String a, String b) => w.vi ? a : b;
    final s = client?.base.chat.session;
    final preview = w.illustration && client == null;
    if (_title(w.screen, w.vi).isEmpty ||
        (!preview && (w.illustration || s?.open != true))) {
      final reconnect = !w.illustration && client?.calls.reconnecting == true;
      return Material(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(
                  reconnect
                      ? Icons.wifi_off_rounded
                      : Icons.lock_outline_rounded,
                  size: 36,
                ),
                const SizedBox(height: 16),
                Text(
                  reconnect
                      ? t(
                          'Đang kết nối lại... Tối đa 30 giây.',
                          'Reconnecting… Up to 30 seconds.',
                        )
                      : t(
                          'Cần phiên đã mở khóa và có kết nối.',
                          'An unlocked, connected session is required.',
                        ),
                  textAlign: TextAlign.center,
                ),
                TextButton(
                  onPressed: w.back,
                  child: Text(t('Quay lại', 'Back')),
                ),
              ],
            ),
          ),
        ),
      );
    }
    final page = _Page(
      key: ValueKey((client, s?.epoch, w.room, w.screen, preview, _retry)),
      owner: w,
      retry: () {
        if (mounted) setState(() => _retry++);
      },
    );
    return preview ? ExcludeFocus(child: IgnorePointer(child: page)) : page;
  }
}

class _Page extends StatefulWidget {
  const _Page({required super.key, required this.owner, required this.retry});
  final FeaturePane owner;
  final VoidCallback retry;
  @override
  State<_Page> createState() => switch (owner.screen) {
    'S06' => _Directory(),
    'S11' => _Upload(),
    'S12' => _Library(),
    'S13' || 'S14' => _Team(),
    'S15' => _History(),
    _ => _Call(),
  };
}

// No root overlays. The confirmation replaces rather than covers the page.
abstract class _Panel extends State<_Page> {
  FeaturePane get w => widget.owner;
  String get room => w.room;
  bool get demo => w.illustration;
  M4Client get client => w.client!;
  ChatSession get session => client.base.chat.session;
  String t(String a, String b) => w.vi ? a : b;
  ColorScheme get colors => Theme.of(context).colorScheme;
  String get title => _title(w.screen, w.vi);
  bool get tab => w.screen == 'S06' || w.screen == 'S15';
  late final int _epoch;
  bool _expired = false, busy = false, slow = false;
  Timer? _timer;
  String? message;
  bool error = false;
  (String, VoidCallback)? _question;
  final _fields = <TextEditingController>[];
  TextEditingController field() {
    final c = TextEditingController();
    _fields.add(c);
    return c;
  }

  bool get valid =>
      mounted && !_expired && (demo || session.open && session.epoch == _epoch);
  bool get live => valid && !demo;
  T? port<T extends Object>() {
    try {
      if (!live) return null;
      final owner = session;
      final epoch = owner.epoch;
      final Object p = owner.transport;
      final T? result = p is FeatureResolver
          ? p.featurePort<T>(owner)
          : p is T ? p : null;
      if (!live ||
          !identical(session, owner) ||
          owner.epoch != epoch ||
          !identical(owner.transport, p)) {
        return null;
      }
      return result;
    } catch (_) {
      return null;
    }
  }

  T require<T extends Object>(T? v) {
    if (!live || v == null) throw FeatureIssue.denied;
    return v;
  }

  void check(bool ok) {
    if (!live || !ok) throw FeatureIssue.unconfirmed;
  }

  String operation() {
    if (!live) throw FeatureIssue.denied;
    final id = client.calls.port.nextOperation();
    if (id.isEmpty) throw FeatureIssue.unavailable;
    return id;
  }

  @override
  void initState() {
    super.initState();
    _epoch = demo ? -1 : session.epoch;
    if (!demo) session.attach(_invalidate);
    scheduleMicrotask(() {
      if (live) act(load);
    });
  }

  Future<void> load();
  void release() {}
  void _invalidate() {
    if (_expired) return;
    _expired = true;
    _timer?.cancel();
    _question = null;
    message = null;
    try {
      release();
    } finally {
      for (final c in _fields) {
        c.clear();
      }
      if (mounted) setState(() {});
    }
  }

  @override
  void dispose() {
    if (!demo) session.detach(_invalidate);
    _timer?.cancel();
    final drop = !_expired;
    _expired = true;
    try {
      if (drop && !demo) release();
    } finally {
      for (final c in _fields) {
        c.dispose();
      }
      super.dispose();
    }
  }

  void change(VoidCallback action) {
    if (live && !busy)
      setState(() {
        message = null;
        error = false;
        action();
      });
  }

  void feedback(String text, {bool failed = false}) {
    if (live)
      setState(() {
        message = text;
        error = failed;
      });
  }

  String issue(FeatureIssue i) => switch (i) {
    FeatureIssue.offline => t(
      'Mất kết nối. Kết nối lại rồi tải lại.',
      'Offline. Reconnect, then reload.',
    ),
    FeatureIssue.permission => t(
      'Chưa cấp quyền. Kiểm tra Cài đặt hệ thống.',
      'Permission denied. Check system settings.',
    ),
    FeatureIssue.unavailable => t(
      'Thiết bị chưa hỗ trợ thao tác này.',
      'This action is unavailable on this device.',
    ),
    FeatureIssue.expired => t(
      'Liên kết đã đổi hoặc hết hạn.',
      'The invitation changed or expired.',
    ),
    FeatureIssue.denied => t(
      'Không còn quyền hoặc mục đã thay đổi.',
      'Access denied or item changed.',
    ),
    FeatureIssue.full => t('Đã hết chỗ.', 'No places left.'),
    FeatureIssue.quota => t(
      'Không đủ dung lượng. Hãy tự dọn Tin nhắn đã lưu.',
      'Not enough space. Free up space in Saved Messages.',
    ),
    FeatureIssue.answered => t(
      'Đã nhận trên thiết bị khác.',
      'Answered on another device.',
    ),
    FeatureIssue.unsupported => t(
      'Không hỗ trợ định dạng này hoặc tệp không an toàn.',
      'Unsupported format or unsafe file.',
    ),
    FeatureIssue.unconfirmed => t(
      'Chưa có xác nhận. Kiểm tra lại trước khi thử lại.',
      'Not confirmed. Check the latest state before retrying.',
    ),
  };
  void act(Future<void> Function() work) async {
    if (!live || busy) return;
    setState(() {
      busy = true;
      slow = false;
      message = null;
      error = false;
      _question = null;
    });
    _timer = Timer(const Duration(seconds: 18), () {
      if (live && busy) setState(() => slow = true);
    });
    try {
      await work();
    } on FeatureIssue catch (i) {
      if (live) feedback(issue(i), failed: true);
    } on SavedCleanupRequired {
      if (live) feedback(issue(FeatureIssue.quota), failed: true);
    } catch (_) {
      if (live) feedback(issue(FeatureIssue.unconfirmed), failed: true);
    } finally {
      _timer?.cancel();
      if (live)
        setState(() {
          busy = false;
          slow = false;
        });
    }
  }

  void ask(String text, VoidCallback yes) {
    change(() => _question = (text, yes));
  }

  void go(String code, String id) {
    if (live) w.go(code, id);
  }

  bool get nested => false;
  bool popLocal() => false;
  void back() {
    if (demo) return;
    if (_question != null) {
      setState(() => _question = null);
      return;
    }
    if (!busy && live && popLocal()) return;
    w.back();
  }

  Widget action(
    IconData icon,
    String label,
    VoidCallback? hit, {
    bool main = false,
    bool danger = false,
  }) {
    final c = danger ? colors.error : colors.primary;
    final press = busy || demo || !live ? null : hit;
    final style = ButtonStyle(
      minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
      foregroundColor: WidgetStatePropertyAll(
        main ? (danger ? colors.onError : colors.onPrimary) : c,
      ),
      backgroundColor: WidgetStatePropertyAll(
        main ? c : colors.surfaceContainerHigh,
      ),
      shape: WidgetStatePropertyAll(
        RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
      ),
    );
    return Opacity(
      opacity: hit == null || busy ? 0.53 : 1,
      child: TextButton.icon(
        style: style,
        onPressed: press,
        icon: Icon(icon, size: 20),
        label: Text(label, softWrap: true),
      ),
    );
  }

  Widget flow(List<Widget> items) => Wrap(
    spacing: 8,
    runSpacing: 8,
    crossAxisAlignment: WrapCrossAlignment.center,
    children: items,
  );
  Widget box(List<Widget> items, {bool accent = false}) {
    final solid =
        MediaQuery.highContrastOf(context) ||
        MediaQuery.disableAnimationsOf(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: (accent ? colors.secondaryContainer : colors.surfaceContainerLow)
            .withValues(
              alpha: solid
                  ? 1
                  : colors.brightness == Brightness.dark
                  ? 0.91
                  : 0.88,
            ),
        border: Border.all(color: colors.outlineVariant),
        borderRadius: BorderRadius.circular(20),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: items,
        ),
      ),
    );
  }

  Widget heading(String label) => Semantics(
    header: true,
    child: Text(
      label,
      style: Theme.of(context).textTheme.titleMedium
          ?.copyWith(fontWeight: FontWeight.w700),
    ),
  );
  Widget hint(String label) => Text(
    label,
    style: Theme.of(context).textTheme.bodyMedium
        ?.copyWith(color: colors.onSurfaceVariant),
  );
  Widget row(
    IconData icon,
    String label,
    String sub,
    VoidCallback? hit, {
    Widget? end,
    VoidCallback? hold,
    bool danger = false,
  }) {
    final face = CircleAvatar(
      radius: 26,
      backgroundColor: danger
          ? colors.errorContainer
          : colors.secondaryContainer,
      foregroundColor: danger
          ? colors.onErrorContainer
          : colors.onSecondaryContainer,
      child: Icon(icon),
    );
    final title = Text(
      label,
      style: TextStyle(
        fontSize: 16,
        fontWeight: FontWeight.w600,
        color: danger ? colors.error : colors.onSurface,
      ),
    );
    final metadata = sub.isEmpty ? null : hint(sub);
    final trailing =
        end ?? (hit == null ? null : const Icon(Icons.chevron_right_rounded));
    final control = trailing == null || trailing is Icon
        ? trailing
        : SizedBox.square(dimension: 48, child: trailing);
    return Material(
      color: colors.surfaceContainerLow,
      borderRadius: BorderRadius.circular(20),
      clipBehavior: Clip.antiAlias,
      child: GestureDetector(
        onSecondaryTap: busy || demo ? null : hold,
        child: InkWell(
          onTap: busy || demo ? null : hit,
          onLongPress: busy || demo ? null : hold,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 76),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              child: LayoutBuilder(
                builder: (context, space) {
                  // Reserve ten scaled ems for the text after the avatar,
                  // its gap and the trailing icon or interactive target.
                  final textWidth =
                      10 * MediaQuery.textScalerOf(context).scale(16);
                  final tailWidth = switch (trailing) {
                    null => 0.0,
                    Icon i => i.size ?? IconTheme.of(context).size ?? 24.0,
                    _ => 48.0,
                  };
                  final available = space.maxWidth - tailWidth;
                  if (space.hasBoundedWidth && available >= 64 + textWidth) {
                    return Row(
                      children: [
                        face,
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [title, if (metadata != null) metadata],
                          ),
                        ),
                        if (control != null) control,
                      ],
                    );
                  }
                  return Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 8,
                    children: [
                      Wrap(
                        spacing: 12,
                        runSpacing: 8,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [face, title],
                      ),
                      if (metadata != null &&
                          control != null &&
                          space.hasBoundedWidth &&
                          available >= textWidth)
                        Row(children: [Expanded(child: metadata), control])
                      else ...[
                        if (metadata != null) metadata,
                        if (control != null)
                          Align(
                            alignment: AlignmentDirectional.centerEnd,
                            child: control,
                          ),
                      ],
                    ],
                  );
                },
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget input(
    TextEditingController c,
    String label, {
    IconData icon = Icons.search_rounded,
    ValueChanged<String>? changed,
    VoidCallback? submit,
    TextInputType? type,
    bool enabled = true,
  }) => TextField(
    controller: c,
    enabled: enabled && !busy && !demo,
    keyboardType: type,
    autocorrect: false,
    enableSuggestions: false,
    enableIMEPersonalizedLearning: false,
    enableInteractiveSelection: false,
    autofillHints: null,
    onChanged: changed,
    onSubmitted: submit == null ? null : (_) => submit(),
    decoration: InputDecoration(
      labelText: label,
      prefixIcon: Icon(icon),
      filled: true,
      fillColor: colors.surfaceContainer,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(29),
        borderSide: BorderSide.none,
      ),
    ),
  );
  Widget options<T>(Map<T, String> choices, T selected, ValueChanged<T> pick) =>
      flow([
        for (final e in choices.entries)
          ChoiceChip(
            label: Text(e.value),
            selected: selected == e.key,
            onSelected: busy || demo ? null : (_) => change(() => pick(e.key)),
            showCheckmark: true,
            shape: const StadiumBorder(),
            chipAnimationStyle: ChipAnimationStyle(
              selectAnimation: AnimationStyle(
                duration: MediaQuery.disableAnimationsOf(context)
                    ? Duration.zero
                    : const Duration(milliseconds: 320),
              ),
            ),
          ),
      ]);
  List<Widget> contents();
  Widget? get footer => null;
  Widget? get cancelBusy => null;
  @override
  Widget build(BuildContext context) {
    if (!valid)
      return Material(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.lock_outline),
                Text(
                  t(
                    'Dữ liệu đã đóng. Kiểm tra lại quyền truy cập.',
                    'Content closed. Recheck access.',
                  ),
                ),
                if (session.open)
                  TextButton(
                    onPressed: widget.retry,
                    child: Text(t('Tải lại', 'Reload')),
                  ),
                TextButton(
                  onPressed: w.back,
                  child: Text(t('Quay lại', 'Back')),
                ),
              ],
            ),
          ),
        ),
      );
    final q = _question;
    final bottom = footer;
    final parts = q != null
        ? [
            Semantics(
              scopesRoute: true,
              explicitChildNodes: true,
              namesRoute: true,
              label: t('Xác nhận', 'Confirm'),
              child: box([
                heading(q.$1),
                flow([
                  action(Icons.close, t('Hủy', 'Cancel'), back),
                  action(
                    Icons.check,
                    t('Xác nhận', 'Confirm'),
                    () {
                      setState(() => _question = null);
                      q.$2();
                    },
                    main: true,
                    danger: true,
                  ),
                ]),
              ]),
            ),
          ]
        : contents();
    return CallbackShortcuts(
      bindings: {const SingleActivator(LogicalKeyboardKey.escape): back},
      child: Focus(
        autofocus: !demo,
        child: Material(
          color: colors.surface,
          child: SafeArea(
            top: false,
            bottom: !tab,
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 840),
                child: Column(
                  children: [
                    Padding(
                      padding: const EdgeInsetsDirectional.fromSTEB(
                        12,
                        4,
                        8,
                        4,
                      ),
                      child: Row(
                        children: [
                          if (!tab || nested || q != null)
                            IconButton(
                              tooltip: t('Quay lại', 'Back'),
                              onPressed: demo ? null : back,
                              icon: const Icon(Icons.arrow_back_rounded),
                            ),
                          Expanded(
                            child: Semantics(
                              header: true,
                              child: Text(
                                title,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context).textTheme.titleLarge
                                    ?.copyWith(fontWeight: FontWeight.w700),
                              ),
                            ),
                          ),
                          if (demo)
                            Flexible(
                              child: Text(
                                t('Minh họa', 'Illustration'),
                                style: TextStyle(color: colors.primary),
                              ),
                            )
                          else if (q == null)
                            IconButton(
                              tooltip: t('Tải lại', 'Reload'),
                              onPressed: busy ? null : () => act(load),
                              icon: const Icon(Icons.refresh_rounded),
                            ),
                        ],
                      ),
                    ),
                    if (busy && !slow) const LinearProgressIndicator(),
                    if (busy && cancelBusy != null) cancelBusy!,
                    if (slow || message != null)
                      Flexible(
                        flex: 1,
                        fit: FlexFit.loose,
                        child: SingleChildScrollView(
                          child: Semantics(
                            liveRegion: true,
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 16,
                                vertical: 4,
                              ),
                              child: Text(
                                slow
                                    ? t(
                                        'Chưa có phản hồi. Quay lại để đóng.',
                                        'No response yet. Go back to close.',
                                      )
                                    : message!,
                                style: TextStyle(
                                  color: error || slow
                                      ? colors.error
                                      : colors.primary,
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    Expanded(
                      flex: 6,
                      child: ListView.separated(
                        key: ValueKey((q != null, nested)),
                        primary: false,
                        keyboardDismissBehavior:
                            ScrollViewKeyboardDismissBehavior.onDrag,
                        padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
                        itemCount: parts.length,
                        separatorBuilder: (_, _) => const SizedBox(height: 12),
                        itemBuilder: (_, i) => parts[i],
                      ),
                    ),
                    if (bottom != null) bottom,
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
