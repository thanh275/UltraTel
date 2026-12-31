part of 'home.dart';

extension SettingsPanel on HomeState {
  String titleFor(String key) => switch (key) {
    'profile' => t('Hồ sơ và QR', 'Profile and QR'),
    'account' => t('Tài khoản', 'Account'),
    'privacy' => t('Quyền riêng tư và bảo mật', 'Privacy and security'),
    'devices' => t('Thiết bị', 'Devices'),
    'notification' => t('Thông báo và âm thanh', 'Notifications and sounds'),
    'appearance' => t('Giao diện', 'Appearance'),
    'language' => t('Ngôn ngữ', 'Language'),
    'about' => t('Giới thiệu UltraTel', 'About UltraTel'),
    'logout' => t('Đăng xuất', 'Sign out'),
    'official' => t('Tin bảo mật', 'Security notices'),
    'startup' => t('Mở cùng máy tính', 'Launch at login'),
    'idle' => t('Tự khóa khi không thao tác', 'Lock when idle'),
    'sync' => t('Đồng bộ danh bạ', 'Sync contacts'),
    'scan' => t('Xác nhận đăng nhập QR', 'Approve QR sign-in'),
    'shortcuts' => t('Phím tắt', 'Keyboard shortcuts'),
    'quit' => t('Thoát hẳn', 'Quit'),
    'blocked' => t('Đã chặn', 'Blocked'),
    'last' => t.action('last_seen'),
    'read' => t.action('receipts'),
    'invite' => t('Mời vào nhóm', 'Group invites'),
    _ => t.action(key),
  };
  Widget item(
    String name,
    IconData icon,
    VoidCallback tap, {
    String? subtitle,
    bool danger = false,
  }) => ListTile(
    leading: Icon(icon, color: danger ? colors.error : colors.primary),
    title: Text(name, style: danger ? TextStyle(color: colors.error) : null),
    subtitle: subtitle == null ? null : Text(subtitle),
    trailing: const Icon(Icons.chevron_right),
    onTap: tap,
  );
  Widget preferences() {
    final system = widget.life;
    return ListView(
      padding: const EdgeInsets.fromLTRB(10, 12, 10, 16),
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 16),
          child: Text(
            t.tabs[3],
            style: Theme.of(context).textTheme.headlineMedium
                ?.copyWith(fontWeight: FontWeight.bold),
          ),
        ),
        for (final v in {
          'profile': Icons.person_outline,
          'account': Icons.manage_accounts_outlined,
          'privacy': Icons.verified_user_outlined,
          'devices': Icons.devices,
          'notification': Icons.notifications_outlined,
          'official': Icons.shield_outlined,
          if ({'IP', 'AN'}.contains(system.platform))
            'scan': Icons.qr_code_scanner,
          if (!system.web && !system.desktop)
            'sync': Icons.contact_phone_outlined,
          'appearance': Icons.palette_outlined,
          'language': Icons.translate,
          if (system.web) 'idle': Icons.lock_clock_outlined,
          if (system.desktop) 'startup': Icons.power_settings_new,
          if (system.desktop) 'shortcuts': Icons.keyboard_outlined,
          'about': Icons.info_outline,
        }.entries)
          item(
            titleFor(v.key),
            v.value,
            () => go(
              {'profile', 'privacy', 'account', 'sync'}.contains(v.key)
                  ? 'S18'
                  : {
                      'notification',
                      'devices',
                      'official',
                      'scan',
                    }.contains(v.key)
                  ? 'S19'
                  : 'S20',
              v.key,
            ),
          ),
        const Divider(),
        item(t.lock, Icons.lock_outline, lock),
        item(titleFor('logout'), Icons.logout, logout, danger: true),
        if (system.desktop)
          item(
            titleFor('quit'),
            Icons.exit_to_app,
            () => widget.event('quit', null),
          ),
      ],
    );
  }

  Future<void> logout() async {
    if (demo) {
      issue(t.sample);
      return;
    }
    final yes = await ask(titleFor('logout'), {'yes': t.confirm}, danger: true);
    if (yes == null || !live) return;
    await work(() async {
      final ok = await chat.profile.confirmLogout(true, api.logout);
      if (ok && mounted) widget.event('logout', null);
      return ok;
    });
  }

  Widget preferencesDetail() {
    final section = panelId.isEmpty
        ? (panel == 'S19'
              ? 'devices'
              : panel == 'S20'
              ? 'appearance'
              : 'profile')
        : panelId;
    return _SettingsDetail(
      key: ValueKey((panel, section)),
      host: this,
      section: section,
    );
  }
}

class _SettingsDetail extends StatefulWidget {
  final HomeState host;
  final String section;
  const _SettingsDetail({
    required super.key,
    required this.host,
    required this.section,
  });
  @override
  State<_SettingsDetail> createState() => _DetailState();
}

class _DetailState extends State<_SettingsDetail> {
  HomeState get h => widget.host;
  Copy get t => h.t;
  PrivatePorts get api => h.api;
  bool get alive => mounted && h.live;
  String get section => widget.section;
  Options? opts;
  List<dev.Device> devices = [];
  List<String> notices = [];
  List<({String id, String name})> blocks = [];
  Map<String, Object>? peer;
  bool? startup;
  int token = 0;
  bool pending = false, problem = false;
  @override
  void initState() {
    super.initState();
    if (!h.demo) reload();
  }

  @override
  void dispose() {
    token++;
    super.dispose();
  }

  Future<void> reload() async {
    if (!alive || h.demo) return;
    final n = ++token;
    setState(() {
      pending = true;
      problem = false;
    });
    try {
      await load(n).timeout(const Duration(seconds: 10));
    } catch (_) {
      if (alive && n == token) {
        problem = true;
        opts = null;
      }
    } finally {
      if (alive && token == n) {
        token++;
        setState(() {
          pending = false;
        });
      }
    }
  }

  Future<void> load(int n) async {
    final v = await api.preferences();
    if (!alive || n != token) return;
    switch (section) {
      case 'startup':
        final actual = await host.invoke<bool>('getStartup');
        if (actual == null) throw StateError('startup');
        startup = actual;
      case 'devices':
        List<dev.Device>? result;
        await h.widget.boot!.devices.show((d) => result = d);
        if (result == null) throw StateError('devices');
        devices = result!;
      case 'official':
        final list = await h.chat.alerts.openOfficial();
        if (list == null) throw StateError('alerts');
        notices = list;
      case 'privacy':
        blocks = await api.blocked();
      default:
        if (h.panel == 'S18' && section == h.room && section.isNotEmpty) {
          peer = await h.chat.profile.viewProfile(section);
          if (peer == null) throw StateError('profile');
        }
    }
    if (alive && n == token) opts = v;
  }

  Future<void> change(Future<bool> Function() write) async {
    if (h.demo) {
      h.issue(t.sample);
      return;
    }
    if (!alive || pending || opts == null) return;
    await h.work(() async {
      final result = await write();
      if (!alive) return false;
      await reload();
      return result && !problem;
    });
  }

  bool _profileCurrent(int n, Options o) {
    final current = opts;
    return alive &&
        !h.demo &&
        !pending &&
        !problem &&
        token == n &&
        current != null &&
        current.name == o.name &&
        current.username == o.username &&
        current.bio == o.bio &&
        current.profileVersion == o.profileVersion;
  }

  Future<void> profile(String field) async {
    final n = token;
    final o = opts;
    if (o == null) return;
    final old = field == 'name'
        ? o.name
        : field == 'bio'
        ? o.bio
        : o.username;
    final value = await h.input(
      field == 'name' ? t('Tên hiển thị', 'Display name') : t.action(field),
      initial: old,
    );
    if (!_profileCurrent(n, o) || value == null || value == old) return;
    if (field == 'bio' && value.trim().isEmpty) {
      h.issue(t('Tiểu sử cần có nội dung.', 'Enter a non-empty bio.'));
      return;
    }
    if (field == 'username' &&
        !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(value)) {
      h.issue(t('Tên người dùng không hợp lệ', 'Invalid username'));
      return;
    }
    await change(
      () async =>
          _profileCurrent(n, o) &&
          (await h.chat.profile.saveProfile(
                field == 'name' ? value : o.name,
                field == 'username' ? value : o.username,
                field == 'bio' ? value : o.bio,
                '',
                o.profileVersion,
                api.operation(),
              )) !=
              null,
    );
  }

  Future<void> clearBio() async {
    final n = token;
    final o = opts;
    if (!alive || h.demo || pending || o == null || o.bio.isEmpty) return;
    final yes = await h.ask(t('Xóa tiểu sử?', 'Remove bio?'), {
      'yes': t('Xóa', 'Remove'),
    });
    if (yes != 'yes' || !_profileCurrent(n, o)) return;
    await change(
      () async =>
          _profileCurrent(n, o) &&
          (await h.chat.profile.saveProfile(
                o.name,
                o.username,
                '',
                '',
                o.profileVersion,
                api.operation(),
                clearBio: true,
              )) !=
              null,
    );
  }

  Future<void> account(auth.Purpose purpose, String title) async {
    final yes = await h.ask(
      title,
      {'yes': t('Tiếp tục', 'Continue')},
      note: t(
        'Cần xác minh lại trên thiết bị này.',
        'Re-verification on this device is required.',
      ),
    );
    if (alive && yes != null) await change(() => api.changeAccount(purpose));
  }

  Future<void> privacy(String key) async {
    if (h.demo) return;
    try {
      final r = await api.privacy(key);
      if (!alive) return;
      final audience = await h.ask(h.titleFor(key), {
        'everyone': t('Mọi người', 'Everyone'),
        'contacts': t.tabs[0],
        'nobody': t('Không ai', 'Nobody'),
        'allow': t('Luôn cho phép', 'Always allow'),
        'deny': t('Không cho phép', 'Never allow'),
      });
      if (audience == null || !alive) return;
      final allow = {...r.allow}, deny = {...r.deny};
      final exception = audience == 'allow' || audience == 'deny';
      if (exception) {
        final peers = {
          for (final row in h.rows)
            if (row.kind == 'direct') row.id: row.title,
        };
        final chosen = audience == 'allow' ? allow : deny;
        final who = await h.ask(h.titleFor(key), {
          for (final p in peers.entries)
            p.key: '${chosen.contains(p.key) ? '✓ ' : ''}${p.value}',
        });
        if (!alive || who == null) return;
        if (!chosen.remove(who)) {
          allow.remove(who);
          deny.remove(who);
          chosen.add(who);
        }
      }
      await change(
        () async =>
            await h.chat.profile.updatePrivacy(
              key,
              exception ? r.audience : audience,
              allow,
              deny,
              opts!.privacyVersion,
              api.operation(),
            ) !=
            null,
      );
    } catch (_) {
      if (alive) h.issue();
    }
  }

  Future<void> device(dev.Device d) async {
    final action = await h.ask(d.label, {
      if (!d.pending && !d.revoked) 'rename': t('Đổi tên', 'Rename'),
      if (d.mayLock) 'lock': t('Khóa thiết bị', 'Lock device'),
      if (d.mayRelease) 'release': t('Mở khóa', 'Unlock'),
      if (!d.current && !d.pending && !d.revoked)
        'revoke': h.titleFor('logout'),
      if (d.current)
        'revokeOthers': t('Đăng xuất các máy khác', 'Sign out other devices'),
    });
    if (action == null || !alive) return;
    String? name;
    if (action == 'rename') {
      name = await h.input(t('Tên thiết bị', 'Device name'), initial: d.label);
      if (name == null || name.isEmpty || !alive) return;
    } else if (await h.ask(d.label, {'accept': t.confirm}, danger: true) ==
            null ||
        !alive) {
      return;
    }
    await change(() async {
      final control = h.widget.boot!.devices;
      final checked = await control.act(
        d.id,
        d.revision,
        dev.Action.values.byName(action),
        name: name,
        target: d,
      );
      return alive && checked;
    });
  }

  Future<void> scan() async {
    if (h.demo) return;
    try {
      final data = await api.scanLogin();
      if (data == null || !alive) return;
      final value = await h.ask(h.titleFor('scan'), {
        'ok': t('Đồng ý', 'Approve'),
        'no': t('Từ chối', 'Decline'),
      }, note: data.display);
      if (!alive || value == null) return;
      final boot = h.widget.boot!;
      await boot.identity.decideQR(
        h.chat.access,
        data.challenge,
        data.binding,
        accept: value == 'ok',
      );
    } catch (_) {
      if (alive) h.issue();
    }
  }

  // Review scenes have no saved options. Keep their selections local.
  Appearance? _sampleAppearance;
  Appearance get _appearance {
    final art = h.widget.art;
    if (art != null) {
      return _sampleAppearance ??
          Appearance(
            art.theme,
            art.language,
            h.widget.wallpaper,
            FontChoice.system,
            0,
          );
    }
    return opts?.appearance ??
        const Appearance('system', 'system', 'bay', FontChoice.system, 0);
  }

  Future<void> appearance({
    String? theme,
    String? lang,
    String? paper,
    FontChoice? size,
  }) async {
    final a = _appearance;
    final next = Appearance(
      theme ?? a.theme,
      lang ?? a.language,
      paper ?? a.wallpaper,
      size ?? a.size,
      a.revision,
    );
    if (h.demo) {
      _sampleAppearance = next;
      h.widget.settings(next);
      return;
    }
    await change(() async {
      final updated = await h.chat.profile.saveSettings(next, api.operation());
      if (updated == null || !alive) return false;
      h.widget.settings(updated);
      return true;
    });
  }

  Future<void> deviceWake() async {
    if (!alive ||
        h.demo ||
        pending ||
        problem ||
        opts == null ||
        !api.supportsDeviceWake)
      return;
    final n = token;
    final alerts = h.chat.alerts;
    bool current() =>
        alive &&
        !h.demo &&
        !pending &&
        !problem &&
        token == n &&
        opts != null &&
        identical(h.chat.alerts, alerts) &&
        api.supportsDeviceWake;
    try {
      final action = await h.ask(
        t('Thông báo trên thiết bị này', 'Notifications on this device'),
        {'enable': t('Bật', 'Enable'), 'disable': t('Tắt', 'Disable')},
        note: t(
          'Khi bạn đồng ý, Firebase dùng mã định danh của bản cài đặt này để gửi tín hiệu đánh thức không chứa nội dung. Tắt sẽ yêu cầu hủy đăng ký cho thiết bị này khi đồng bộ.',
          'With your consent, Firebase uses this installation ID for wake signals without content. Disabling requests withdrawal for this device on sync.',
        ),
      );
      if (!current() || (action != 'enable' && action != 'disable')) return;
      await change(() async {
        if (!current()) return false;
        final committed = await api.chooseDeviceWake(action == 'enable');
        if (!current() || !committed) return false;
        try {
          await alerts.reconcileTarget();
        } catch (_) {
          // The committed choice remains pending for a later sync.
        }
        return current();
      });
    } catch (_) {
      if (current()) h.issue();
    }
  }

  Future<void> sounds(
    String id,
    bool enabled, {
    String? tone,
    String? ring,
  }) async {
    final o = opts;
    if (o == null) return;
    final kinds = {...o.kinds};
    final kind = AlertKind.values.where((v) => v.name == id).firstOrNull;
    if (kind != null) {
      if (enabled) {
        kinds.add(kind);
      } else {
        kinds.remove(kind);
      }
    }
    await change(
      () async =>
          await h.chat.alerts.save(
            kinds,
            id == 'sound' ? enabled : o.sound,
            id == 'vibrate' ? enabled : o.vibrate,
            id == 'badge' ? enabled : o.badge,
            tone ?? o.tone,
            ring ?? o.ring,
            o.tones,
            o.alertVersion,
            api.operation(),
            mentions: id == 'mentions' ? enabled : o.mentions,
            replies: id == 'replies' ? enabled : o.replies,
          ) !=
          null,
    );
  }

  Widget choice(String title, bool current, VoidCallback tap) => ListTile(
    title: Text(title),
    selected: current,
    trailing: current ? const Icon(Icons.check) : null,
    onTap: tap,
  );

  Color _paperColor(String paper) {
    final c = h.colors;
    return paper == 'plain'
        ? c.surface
        : Color.lerp(
            c.surface,
            c.secondaryContainer,
            paper == 'sea' ? .92 : .54,
          )!;
  }

  Widget _sampleBubble(String text, {bool own = false}) {
    final c = h.colors;
    final dark = c.brightness == Brightness.dark;
    final sent = dark
        ? Color.lerp(c.secondaryContainer, c.primary, .23)!
        : c.primary;
    final alignment = own ? Alignment.centerRight : Alignment.centerLeft;
    final alpha = MediaQuery.highContrastOf(context) ? 1.0 : (own ? .97 : .94);
    return Align(
      alignment: alignment,
      child: FractionallySizedBox(
        widthFactor: .88,
        child: Align(
          alignment: alignment,
          child: Container(
            decoration: BoxDecoration(
              color: (own ? sent : c.surface).withValues(alpha: alpha),
              borderRadius: BorderRadius.circular(20),
            ),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            // The app already applies the chosen scale to MediaQuery.
            child: Text(
              text,
              style: TextStyle(
                color: own && !dark ? c.onPrimary : c.onSurface,
                fontSize: 16,
                height: 1.32,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _settingGroup(String title, Widget child) => Padding(
    padding: const EdgeInsets.only(bottom: 16),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Semantics(
          header: true,
          child: Text(
            title,
            style: Theme.of(context).textTheme.titleMedium
                ?.copyWith(fontWeight: FontWeight.w700),
          ),
        ),
        child,
      ],
    ),
  );

  Widget _choices<T>(
    String title,
    T selected,
    Map<T, Widget> labels,
    ValueChanged<T> select,
  ) => _settingGroup(
    title,
    Wrap(
      spacing: 8,
      runSpacing: 6,
      children: [
        for (final entry in labels.entries)
          ChoiceChip(
            label: entry.value,
            selected: entry.key == selected,
            showCheckmark: true,
            onSelected: (active) {
              if (active) select(entry.key);
            },
          ),
      ],
    ),
  );

  Widget _swatch(String paper, String label, IconData icon) => Column(
    mainAxisSize: MainAxisSize.min,
    spacing: 4,
    children: [
      Container(
        width: 72,
        height: 40,
        decoration: BoxDecoration(
          color: _paperColor(paper),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: h.colors.outline),
        ),
        child: Icon(icon, color: h.colors.primary),
      ),
      Text(label, textAlign: TextAlign.center),
    ],
  );

  Widget _appearancePanel(Appearance a) {
    final c = h.colors;
    final papers = {
      'bay': (t('Vịnh ngọc', 'Jade Bay'), Icons.landscape_outlined),
      'plain': (t('Đơn sắc', 'Solid'), Icons.crop_square),
      'sea': (t('Nước biển', 'Sea'), Icons.waves),
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _settingGroup(
          t('Xem trước trò chuyện', 'Chat preview'),
          Container(
            decoration: BoxDecoration(
              color: _paperColor(h.widget.wallpaper),
              border: Border.all(color: c.outlineVariant),
              borderRadius: BorderRadius.circular(24),
            ),
            padding: const EdgeInsets.all(12),
            child: Column(
              spacing: 12,
              children: [
                _sampleBubble(t('Gặp ở bến tàu nhé?', 'Meet by the pier?')),
                _sampleBubble(t('Hẹn gặp bạn!', 'See you there!'), own: true),
              ],
            ),
          ),
        ),
        _choices(
          t('Chế độ màu', 'Theme'),
          a.theme,
          {
            for (final name in ['light', 'dark', 'system'])
              name: Text(t.action(name)),
          },
          (theme) => appearance(theme: theme),
        ),
        _choices(
          t('Cỡ chữ', 'Text size'),
          a.size,
          {
            FontChoice.small: Text(t('Nhỏ', 'Small')),
            FontChoice.medium: Text(t('Vừa', 'Medium')),
            FontChoice.large: Text(t('Lớn', 'Large')),
            FontChoice.veryLarge: Text(t('Rất lớn', 'Extra large')),
            FontChoice.system: Text(t.action('system')),
          },
          (size) => appearance(size: size),
        ),
        _choices(
          t('Hình nền', 'Wallpaper'),
          a.wallpaper,
          {
            for (final p in papers.entries)
              p.key: _swatch(p.key, p.value.$1, p.value.$2),
          },
          (paper) => appearance(paper: paper),
        ),
      ],
    );
  }

  Widget _languagePanel(String language) {
    final system =
        WidgetsBinding.instance.platformDispatcher.locale.languageCode;
    final resolved = system == 'vi' ? 'Tiếng Việt' : 'English';
    return _settingGroup(
      t('Ngôn ngữ ứng dụng', 'App language'),
      Column(
        children: [
          for (final item in {
            'vi': 'Tiếng Việt',
            'en': 'English',
            'system': t.action('system'),
          }.entries)
            ListTile(
              selected: item.key == language,
              leading: Icon(
                item.key == language
                    ? Icons.radio_button_checked
                    : Icons.radio_button_unchecked,
              ),
              title: Text(item.value),
              subtitle: item.key == 'system' ? Text(resolved) : null,
              onTap: item.key == language ? null : () => appearance(lang: item.key),
            ),
        ],
      ),
    );
  }

  Widget _shortcut(String keys, String action, [String? hint]) {
    final style = Theme.of(context).textTheme;
    final c = h.colors;
    final description = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(action, style: style.titleSmall),
        if (hint != null)
          Text(
            hint,
            style: style.bodyMedium?.copyWith(color: c.onSurfaceVariant),
          ),
      ],
    );
    final keycaps = Semantics(
      label: keys == '↑' ? t('Mũi tên lên', 'Up arrow') : keys,
      excludeSemantics: true,
      child: Wrap(
        spacing: 5,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          for (final key in keys.split(' '))
            if (key == '+')
              Text(key, style: style.bodyMedium)
            else
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: c.surfaceContainerHigh,
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: c.outline),
                ),
                child: Text(key, style: style.labelLarge),
              ),
        ],
      ),
    );
    return MergeSemantics(
      child: LayoutBuilder(
        builder: (context, box) {
          if (box.maxWidth < MediaQuery.textScalerOf(context).scale(14) * 34) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 6,
              children: [description, keycaps],
            );
          }
          return Row(
            spacing: 16,
            children: [
              Expanded(flex: 3, child: description),
              Flexible(flex: 2, child: keycaps),
            ],
          );
        },
      ),
    );
  }

  Widget _shortcutGroup(String title, List<Widget> rows) => Align(
    alignment: Alignment.topCenter,
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 640),
      child: _settingGroup(
        title,
        Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (var i = 0; i < rows.length; i++) ...[
              if (i > 0) const Divider(height: 20),
              rows[i],
            ],
          ],
        ),
      ),
    ),
  );

  List<Widget> contents() {
    final o = opts;
    final a = o?.appearance;
    final system = h.widget.life;
    switch (section) {
      case 'profile':
        return [
          if (!h.demo) api.qrView(account: true) ?? Text(t.empty),
          h.item(
            t('Tên hiển thị', 'Display name'),
            Icons.person_outline,
            () => profile('name'),
            subtitle: o?.name,
          ),
          for (final k in ['username', 'bio'])
            h.item(
              t.action(k),
              k == 'bio' ? Icons.notes : Icons.alternate_email,
              () => profile(k),
              subtitle: k == 'bio' ? o?.bio : o?.username,
            ),
          if (o != null && o.bio.isNotEmpty && !h.demo)
            h.item(
              t('Xóa tiểu sử', 'Remove bio'),
              Icons.delete_outline,
              clearBio,
            ),
          h.item(
            t.action('avatar'),
            Icons.add_a_photo_outlined,
            () => change(() => api.attachItem('', 'avatar', null)),
          ),
        ];
      case 'account':
        return [
          for (final v in {
            auth.Purpose.phone: t.action('phone'),
            auth.Purpose.email: 'Email',
            auth.Purpose.openPin: t('Đổi PIN mở', 'Change unlock PIN'),
            auth.Purpose.erasePin: t(
              'Đặt hoặc đổi PIN xóa',
              'Set or change deletion PIN',
            ),
          }.entries)
            h.item(v.value, Icons.lock_outline, () => account(v.key, v.value)),
          ListTile(
            title: Text(
              t(
                'Không thể khôi phục PIN mở.',
                'The unlock PIN cannot be recovered.',
              ),
            ),
          ),
        ];
      case 'privacy':
        return [
          for (final k in [
            'phone',
            'username',
            'avatar',
            'bio',
            'online',
            'last',
            'read',
            'message',
            'call',
            'invite',
          ])
            h.item(h.titleFor(k), Icons.visibility_outlined, () => privacy(k)),
          const Divider(),
          Text(h.titleFor('blocked')),
          if (blocks.isEmpty) Text(t.empty),
          for (final b in blocks)
            h.item(b.name, Icons.block, () async {
              if (await h.ask(b.name, {'unblock': t('Bỏ chặn', 'Unblock')}) !=
                      null &&
                  alive)
                await change(() => api.setBlock(b.id, false));
            }),
        ];
      case 'devices':
        return [
          if (devices.isEmpty) Text(t.empty),
          for (final d in devices)
            h.item(
              d.label,
              Icons.devices,
              () => device(d),
              subtitle:
                  '${d.current ? t('Máy này · ', 'This device · ') : ''}${d.platform} · ${d.os} · ${d.version}\n${d.ip} · ${d.region}\n${d.login?.toLocal() ?? '—'} → ${d.lastSeen.toLocal()}${d.locked ? t(' · Đã khóa', ' · Locked') : ''}'
                  "${d.revoked ? t(' · Đã đăng xuất', ' · Signed out') : ''}"
                  "${d.pending ? t(' · Nhập sai PIN', ' · Failed PIN entry') : ''}",
            ),
        ];
      case 'scan':
        return [h.item(h.titleFor('scan'), Icons.qr_code_scanner, scan)];
      case 'official':
        return [
          h.item(
            t('Quản lý thiết bị', 'Manage devices'),
            Icons.devices,
            () {
              if (alive) h.go('S19', 'devices');
            },
            subtitle: t(
              'Kiểm tra, khóa hoặc đăng xuất các thiết bị lạ.',
              'Check, lock or sign out unfamiliar devices.',
            ),
          ),
          if (notices.isEmpty) Text(t.empty),
          for (final ref in notices)
            if (api.peek(ref) case final value?) ListTile(title: Text(value)),
        ];
      case 'sync':
        return [
          SwitchListTile(
            title: Text(h.titleFor('sync')),
            value: o?.contacts ?? false,
            onChanged: o == null
                ? null
                : (v) => change(
                    () =>
                        api.syncContacts(v, settingsRevision: o.consentVersion),
                  ),
          ),
        ];
      case 'notification':
        return [
          if (!h.demo && o != null && api.supportsDeviceWake)
            h.item(
              t('Thông báo trên thiết bị này', 'Notifications on this device'),
              Icons.notifications_active_outlined,
              deviceWake,
            ),
          for (final k in AlertKind.values)
            SwitchListTile(
              title: Text(t.action(k.name)),
              value: o?.kinds.contains(k) ?? false,
              onChanged: (v) => sounds(k.name, v),
            ),
          const Divider(),
          for (final v in {
            'sound': (t('Âm thanh', 'Sound'), o?.sound),
            'vibrate': (t('Rung', 'Vibrate'), o?.vibrate),
            'badge': (t('Huy hiệu', 'Badges'), o?.badge),
            'mentions': (
              t('Ngoại lệ nhắc tên', 'Allow mentions when muted'),
              o?.mentions,
            ),
            'replies': (
              t('Ngoại lệ trả lời', 'Allow replies when muted'),
              o?.replies,
            ),
          }.entries)
            SwitchListTile(
              title: Text(v.value.$1),
              value: v.value.$2 ?? false,
              onChanged: (b) => sounds(v.key, b),
            ),
          if (o != null)
            for (final entry in [false, true])
              h.item(
                entry
                    ? t('Nhạc chuông', 'Ringtone')
                    : t('Âm báo', 'Alert tone'),
                Icons.music_note,
                () async {
                  final key = await h.ask(h.titleFor('notification'), {
                    for (final name in o.tones) name: name,
                  });
                  if (key != null && alive)
                    await sounds(
                      '',
                      true,
                      tone: entry ? null : key,
                      ring: entry ? key : null,
                    );
                },
                subtitle: entry ? o.ring : o.tone,
              ),
        ];
      case 'appearance':
      case 'language':
        return [
          Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 640),
              child: section == 'appearance'
                  ? _appearancePanel(a ?? _appearance)
                  : _languagePanel((a ?? _appearance).language),
            ),
          ),
        ];
      case 'about':
        return [
          const Emblem(),
          const ListTile(title: Text('UltraTel'), subtitle: Text('0.5.0 · M5')),
        ];
      case 'idle':
        return [
          for (final n in Lifecycle.choices)
            choice(
              '$n ${t(n == 1 ? 'phút' : 'phút', n == 1 ? 'minute' : 'minutes')}',
              system.minutes == n,
              () => change(() async {
                if (!await api.setIdle(n) || !alive) return false;
                final v = await api.preferences();
                if (!alive || v.idleMinutes != n) return false;
                system.applyIdle(n);
                return true;
              }),
            ),
        ];
      case 'startup':
        return [
          SwitchListTile(
            value: startup == true,
            title: Text(h.titleFor('startup')),
            onChanged: startup == null
                ? null
                : (v) => change(
                    () async =>
                        await host.invoke<bool>('startup', v) == true &&
                        await host.invoke<bool>('getStartup') == v,
                  ),
          ),
        ];
      case 'shortcuts':
        final cmd = system.platform == 'MC' ? '⌘' : 'Ctrl';
        return [
          _shortcutGroup(t('Trong ô soạn tin', 'In the message box'), [
            _shortcut('Enter', t('Gửi', 'Send')),
            _shortcut(
              'Shift + Enter',
              t('Xuống dòng', 'New line'),
              t(
                'Viết tiếp trong cùng một tin nhắn.',
                'Keep writing in the same message.',
              ),
            ),
            _shortcut(
              '↑',
              t.action('edit'),
              t(
                'Khi ô soạn tin trống, mở tin gần nhất của bạn còn sửa được.',
                'With the box empty, edit your latest editable message.',
              ),
            ),
            _shortcut(
              '$cmd + V',
              t('Dán ảnh', 'Paste image'),
              t(
                'Dùng khi bạn vừa sao chép một ảnh.',
                'Use when the clipboard contains an image.',
              ),
            ),
          ]),
          _shortcutGroup(t('Chọn và sao chép', 'Select and copy'), [
            _shortcut(
              'Shift + Click',
              t.action('select'),
              t(
                'Giữ Shift và nhấp vào tin đầu rồi tin cuối để chọn cả đoạn.',
                'Hold Shift and click both ends of a message range.',
              ),
            ),
            _shortcut(
              '$cmd + C',
              t.action('copy'),
              t(
                'Rời ô nhập để sao chép văn bản trong các tin đã chọn.',
                'Leave the text field to copy text from selected messages.',
              ),
            ),
          ]),
          _shortcutGroup(t('Tìm và tạo chat', 'Find and start chats'), [
            Text(
              t(
                'Rời ô nhập trước khi dùng các phím này.',
                'Move focus out of any text field first.',
              ),
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            _shortcut(
              '$cmd + F',
              t.search,
              t(
                'Nếu đang mở một cuộc trò chuyện, chỉ tìm trong đó.',
                'If a chat is open, search just that chat.',
              ),
            ),
            _shortcut(
              '$cmd + N',
              t('Tạo chat', 'New chat'),
              t(
                'Mở Danh bạ để chọn người nhận.',
                'Open Contacts to choose a recipient.',
              ),
            ),
            _shortcut('$cmd + Shift + N', t('Tạo nhóm', 'New group')),
          ]),
          _shortcutGroup(t('Ứng dụng', 'App'), [
            _shortcut('Esc', t.back),
            _shortcut('$cmd + L', t.lock),
          ]),
        ];
      default:
        return [
          if (peer == null)
            Text(t.empty)
          else
            for (final e in peer!.entries)
              if ({'name', 'username', 'phone', 'bio'}.contains(e.key))
                ListTile(title: Text('${e.value}')),
        ];
    }
  }

  @override
  Widget build(BuildContext context) {
    final title = h.panel == 'S18' && section == h.room
        ? h.titleFor('profile')
        : h.titleFor(section);
    return Column(
      children: [
        ListTile(
          leading: h.icon(t.back, Icons.arrow_back, h.back),
          title: Text(title),
          trailing: h.icon(t.retry, Icons.refresh, reload),
        ),
        Expanded(
          child: pending
              ? const Center(child: CircularProgressIndicator())
              : problem
              ? h.empty(
                  t.unavailable,
                  Icons.sync_problem,
                  action: t.retry,
                  onTap: reload,
                )
              : ListView(
                  padding: const EdgeInsets.all(12),
                  children: contents(),
                ),
        ),
      ],
    );
  }
}
