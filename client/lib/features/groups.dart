part of 'pane.dart';

bool _validTeam(TeamView team, String id) {
  final people = team.members;
  return id.isNotEmpty &&
      team.id == id &&
      team.self.isNotEmpty &&
      team.version > 0 &&
      people.length <= 500 &&
      people.map((m) => m.id).toSet().length == people.length &&
      people.where((m) => m.role == 'owner').length == 1 &&
      people.every(
        (m) =>
            m.id.isNotEmpty &&
            const {'owner', 'deputy', 'member'}.contains(m.role),
      ) &&
      people.any((m) => m.id == team.self && m.role == team.role);
}

class _Team extends _Panel {
  late final _name = field(),
      _link = field(),
      _entry = field(),
      _memberSearch = field(),
      _custom = field();
  int _duration = 300;
  String _by = 'username', _section = 'members';
  String? _member;
  TeamView? _team;
  List<MemberView> _candidates = [];
  (Invitation, Preview, String)? _offer;
  (String, String, String)? _candidate;
  TeamPort? get bridge => port<TeamPort>();
  GroupsController get groups => client.base.groups;
  bool get _info => w.screen == 'S14';
  @override
  String get title => _info
      ? super.title
      : room.isEmpty
      ? t('Tạo nhóm', 'New group')
      : t('Quản lý nhóm', 'Manage group');
  @override
  void release() {
    _team = null;
    _candidate = null;
    _offer = null;
    _member = null;
    _candidates = [];
  }

  @override
  Future<void> load() async {
    release();
    if (bridge == null) throw FeatureIssue.unavailable;
    if (room.isEmpty) {
      if (_info) throw FeatureIssue.denied;
      return;
    }
    final team = require(await bridge!.team(session, room));
    if (!_validTeam(team, room)) throw FeatureIssue.denied;
    _team = team;
  }

  @override
  bool get nested => _member != null;
  @override
  bool popLocal() {
    if (_member == null) return false;
    change(() => _member = null);
    return true;
  }

  Future<void> _create() async {
    final name = _name.text.trim();
    if (name.isEmpty) return;
    final profile = require(
      await require(bridge).sealProfile(session, null, 'create', name),
    );
    final result = require(await groups.create(profile, operation()));
    if (result case {'group': String id, 'version': int v}
        when id.isNotEmpty && v > 0) {
      _name.clear();
      go('S14', id);
    } else {
      throw FeatureIssue.unconfirmed;
    }
  }

  Future<void> _preview(bool scan) async {
    _offer = null;
    final ui = require(bridge);
    final link = await ui.invitation(
      session,
      scan: scan,
      link: scan ? null : _link.text.trim(),
    );
    if (!live || link == null) return;
    if (!const {'qr', 'link', 'share'}.contains(link.channel))
      throw FeatureIssue.denied;
    final card = await groups.preview(link.group, link.token);
    if (!live) return;
    if (card == null || card.version < 1) throw FeatureIssue.expired;
    final name = require(await ui.previewName(session, card));
    if (name.isEmpty) throw FeatureIssue.denied;
    _offer = (link, card, name);
  }

  Future<void> _join(String channel, {String? target}) async {
    final offer = _offer, team = _team;
    final incoming = target == null;
    if (incoming) {
      if (offer == null || offer.$1.channel != channel || room.isNotEmpty)
        throw FeatureIssue.denied;
    } else {
      final g = require(team);
      if (channel != 'reject' && g.members.length >= 500)
        throw FeatureIssue.full;
      final review = channel == 'approve' || channel == 'reject';
      if (review
          ? g.role == 'member' || !g.pending.any((m) => m.id == target)
          : !g.canInvite)
        throw FeatureIssue.denied;
    }
    final id = incoming ? offer!.$1.group : room;
    final result = require(
      await groups.join(
        id,
        incoming ? offer!.$2.version : team!.version,
        channel,
        operation(),
        invitation: incoming ? offer!.$1.token : null,
        target: target,
      ),
    );
    if (result.receipt.isEmpty) throw FeatureIssue.unconfirmed;
    final outcome = switch (result.state) {
      'joined' => t('Đã xác nhận tham gia.', 'Membership confirmed.'),
      'pending' => t('Đang chờ duyệt.', 'Awaiting approval.'),
      'rejected' => t('Đã từ chối yêu cầu.', 'Request declined.'),
      _ => throw FeatureIssue.unconfirmed,
    };
    _offer = null;
    _candidate = null;
    _link.clear();
    _entry.clear();
    if (incoming && result.state == 'joined') {
      go('S14', id);
      return;
    }
    if (!incoming) await load();
    feedback(outcome);
  }

  Future<void> _resolve() async {
    _candidate = null;
    final by = _by, value = _entry.text.trim();
    if (value.isEmpty) return;
    final result = require(
      await client.base.chat.contacts.lookup(by, value, operation()),
    );
    if (result case {'profile_ref': String id, 'name': String name}
        when id.isNotEmpty && name.isNotEmpty) {
      _candidate = (id, name, by);
    } else {
      throw FeatureIssue.denied;
    }
  }

  bool _can(TeamView g, String op, [MemberView? m]) {
    if (m != null && (m.id == g.self || m.id.isEmpty || m.role == 'owner'))
      return false;
    if (op == 'promote' && m?.role != 'member' ||
        op == 'demote' && m?.role != 'deputy')
      return false;
    return GroupsController.visible(g.role, op, targetRole: m?.role);
  }

  Future<void> _mutate(
    TeamView g,
    String op, {
    MemberView? member,
    bool? enabled,
    String? setting,
    String? value,
  }) async {
    if (g != _team || !_can(g, op, member)) throw FeatureIssue.denied;
    if (op == 'rename' || op == 'description') {
      if (_entry.text.trim().isEmpty) return;
      value = require(
        await require(bridge)
            .sealProfile(session, room, op, _entry.text.trim()),
      );
    } else if (op == 'avatar') {
      value = await require(bridge).avatar(session, room);
      if (!live || value == null) return;
    }
    // GroupsController.changed invalidates the epoch synchronously on a reply.
    // Never paint the prior membership back, including on leave or disband.
    final result = await groups.action(
      room,
      g.version,
      g.role,
      op,
      operation(),
      target: member?.id,
      targetRole: member?.role,
      value: value,
      enabled: enabled,
      setting: setting,
      confirmed: op == 'disband',
    );
    if (live && result == null) throw FeatureIssue.unconfirmed;
  }

  String _role(String value) => switch (value) {
    'owner' => t('Chủ nhóm', 'Owner'),
    'deputy' => t('Phó nhóm', 'Deputy'),
    _ => t('Thành viên', 'Member'),
  };
  List<Widget> _creation() => [
    box([
      heading(t('Tạo nhóm', 'Create group')),
      input(
        _name,
        t('Tên nhóm', 'Group name'),
        icon: Icons.group_outlined,
        changed: (_) => change(() {}),
      ),
      hint(
        t(
          'Tối đa 500 người, có thể mời sau. Mặc định không duyệt, không chia sẻ lịch sử cũ.',
          'Up to 500 people. Invite later. Approval and earlier history are off by default.',
        ),
      ),
      action(
        Icons.group_add_outlined,
        t('Tạo nhóm', 'Create group'),
        _name.text.trim().isEmpty || bridge == null ? null : () => act(_create),
        main: true,
      ),
    ]),
    box([
      heading(t('Tham gia nhóm', 'Join group')),
      input(
        _link,
        t('Liên kết mời', 'Invitation link'),
        icon: Icons.link,
        changed: (_) => change(() => _offer = null),
      ),
      flow([
        action(
          Icons.visibility_outlined,
          t('Xem trước', 'Preview'),
          bridge == null || _link.text.trim().isEmpty
              ? null
              : () => act(() => _preview(false)),
        ),
        action(
          Icons.qr_code_scanner,
          t('Quét QR', 'Scan QR'),
          bridge == null ? null : () => act(() => _preview(true)),
        ),
      ]),
      if (_offer case final card?) ...[
        heading(card.$3),
        action(
          Icons.login,
          t('Tham gia', 'Join'),
          () => act(() => _join(card.$1.channel)),
          main: true,
        ),
      ],
    ]),
  ];
  Widget _summary(TeamView g) => box([
    Row(
      children: [
        CircleAvatar(
          radius: 26,
          backgroundColor: colors.primary,
          foregroundColor: colors.onPrimary,
          child: const Icon(Icons.groups_2_outlined),
        ),
        const SizedBox(width: 12),
        Expanded(child: heading(g.name)),
      ],
    ),
    if (g.description.isNotEmpty) Text(g.description),
    hint('${_role(g.role)} · ${g.members.length}/500'),
    flow([
      action(
        Icons.chat_outlined,
        t('Nhắn tin', 'Message'),
        () => go('S08', room),
        main: true,
      ),
      if (g.canCall)
        action(
          Icons.call_outlined,
          t('Gọi nhóm', 'Group call'),
          () => go('S17', room),
        ),
      action(
        Icons.collections_outlined,
        t('Kho', 'Shared items'),
        () => go('S12', room),
      ),
    ]),
  ], accent: true);
  List<Widget> _invite(TeamView g) {
    final full = g.members.length >= 500;
    final contacts = demo ? _samples.candidates : _candidates;
    return [
      if (full) hint(issue(FeatureIssue.full)),
      if (!full) ...[
        options(
          {
            'username': t('Tên người dùng', 'Username'),
            'phone': t('Số điện thoại', 'Phone'),
            'contact': t('Danh bạ', 'Contacts'),
          },
          _by,
          (v) {
            _by = v;
            _candidate = null;
            _entry.clear();
          },
        ),
        if (_by == 'contact') ...[
          action(
            Icons.contacts_outlined,
            t('Chọn liên hệ', 'Choose contact'),
            () => act(() async {
              final list = await require(bridge).candidates(session, room);
              if (live) _candidates = list;
            }),
          ),
          for (final m in contacts)
            row(
              Icons.person_outline,
              m.name,
              '',
              () => change(() => _candidate = (m.id, m.name, 'contact')),
            ),
        ] else
          input(
            _entry,
            t('Tìm người để mời', 'Find someone to invite'),
            submit: () => act(_resolve),
            changed: (_) => change(() => _candidate = null),
          ),
        if (_by != 'contact')
          action(Icons.search, t('Tra cứu', 'Look up'), () => act(_resolve)),
        if (_candidate case final c?)
          row(
            Icons.person_add_outlined,
            c.$2,
            t('Thêm nếu được phép', 'Add if allowed'),
            () => ask(
              '${t('Mời', 'Invite')} ${c.$2}?',
              () => act(() => _join(c.$3, target: c.$1)),
            ),
          ),
      ],
      hint(
        t(
          'Nếu không thể thêm trực tiếp, hãy gửi lời mời.',
          'If a direct add is unavailable, send an invitation.',
        ),
      ),
      flow([
        for (final qr in [false, true])
          action(
            qr ? Icons.qr_code : Icons.ios_share,
            qr ? t('Mã QR', 'QR code') : t('Chia sẻ liên kết', 'Share link'),
            () => act(() async {
              check(
                await require(bridge)
                    .shareInvite(session, room, g.version, qr: qr),
              );
            }),
          ),
        if (_can(g, 'rotate'))
          action(
            Icons.autorenew,
            t('Đặt lại', 'Reset'),
            () => ask(
              t(
                'Vô hiệu cả liên kết và QR cũ?',
                'Invalidate both the old link and QR code?',
              ),
              () => act(() => _mutate(g, 'rotate')),
            ),
          ),
      ]),
    ];
  }

  List<Widget> _policies(TeamView g) {
    final labels = {
      'text': t('Văn bản', 'Text'),
      'image': t('Ảnh', 'Photos'),
      'video': t('Video', 'Video'),
      'file': t('Tệp', 'Files'),
      'voice': t('Tin thoại', 'Voice'),
      'link': t('Liên kết', 'Links'),
      'emoji': t('Emoji', 'Emoji'),
      'poll': t('Bình chọn', 'Polls'),
      'call': t('Bắt đầu cuộc gọi', 'Start a call'),
      'invite': t('Mời thành viên', 'Invite members'),
      'adminsOnly': t('Chỉ quản trị được nhắn', 'Admins only can post'),
    };
    return [
      heading(t('Quyền thành viên', 'Member permissions')),
      for (final e in {
        'approval': t('Duyệt thành viên', 'Approve members'),
        'history': t(
          'Chia sẻ lịch sử cho lần gia nhập mới',
          'Share past history with future joiners',
        ),
        ...labels,
      }.entries)
        if (({
              'approval': g.approval,
              'history': g.history,
              ...g.switches,
            })[e.key]
            case final bool on)
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(e.value),
            value: on,
            onChanged: busy || demo
                ? null
                : (v) => ask(
                    '${e.value}: ${v ? t('Bật', 'On') : t('Tắt', 'Off')}?',
                    () => act(
                      () => _mutate(
                        g,
                        labels.containsKey(e.key) ? 'policy' : e.key,
                        enabled: v,
                        setting: e.key,
                      ),
                    ),
                  ),
          ),
      hint(
        t(
          'Ghim tin và thay đổi thông tin dành cho chủ và phó nhóm.',
          'Only owners and deputies may pin or edit group info.',
        ),
      ),
    ];
  }

  String _memberCount(int shown, int total, bool filtering) {
    if (total == 0) {
      return t('Chưa có thành viên để hiển thị.', 'No members to display.');
    }
    final count = t(
      '$total thành viên',
      total == 1 ? '1 member' : '$total members',
    );
    if (!filtering) return count;
    if (shown == 0) {
      return t(
        'Không có tên phù hợp. Thử nhập một phần tên hoặc xóa từ khóa.',
        'No matching names. Try part of a name or clear the search.',
      );
    }
    return t('Hiển thị $shown trong số $count', 'Showing $shown of $count');
  }

  List<Widget> _members(TeamView g) {
    final selected = g.members.where((m) => m.id == _member).firstOrNull;
    if (selected != null) {
      final labels = {
        'promote': t('Bổ nhiệm phó nhóm', 'Promote to deputy'),
        'demote': t('Hạ quyền', 'Demote'),
        'transfer': t('Chuyển quyền chủ nhóm', 'Transfer ownership'),
        'remove': t('Loại khỏi nhóm', 'Remove member'),
        'ban': t('Loại và chặn quay lại', 'Remove and ban'),
        'unmute': t('Cho phép nhắn lại', 'Allow posting'),
      };
      return [
        row(
          Icons.person_outline,
          selected.name,
          _role(selected.role),
          back,
          end: const Icon(Icons.close),
        ),
        if (!selected.muted && _can(g, 'mute', selected))
          box([
            heading(t('Cấm nhắn tin', 'Restrict posting')),
            options(
              {
                300: t('5 phút', '5 min'),
                1800: t('30 phút', '30 min'),
                3600: t('1 giờ', '1 hour'),
                86400: t('1 ngày', '1 day'),
                604800: t('7 ngày', '7 days'),
                0: t('Vĩnh viễn', 'Indefinitely'),
                -1: t('Tùy chỉnh', 'Custom'),
              },
              _duration,
              (v) => _duration = v,
            ),
            if (_duration < 0)
              input(
                _custom,
                t('Số phút', 'Minutes'),
                icon: Icons.timer_outlined,
                type: TextInputType.number,
                changed: (_) => change(() {}),
              ),
            action(Icons.timer_off_outlined, t('Cấm nhắn', 'Restrict'), () {
              final seconds = _duration < 0
                  ? (int.tryParse(_custom.text.trim()) ?? 0) * 60
                  : _duration;
              if (_duration < 0 && (seconds <= 0 || seconds > 9223372036)) {
                feedback(
                  t('Thời hạn không hợp lệ.', 'Invalid duration.'),
                  failed: true,
                );
                return;
              }
              ask(
                '${t('Cấm nhắn', 'Restrict')} · ${selected.name}?',
                () => act(
                  () => _mutate(g, 'mute', member: selected, value: '$seconds'),
                ),
              );
            }),
          ]),
        for (final e in labels.entries)
          if ((e.key != 'unmute' || selected.muted) && _can(g, e.key, selected))
            action(
              Icons.manage_accounts_outlined,
              e.value,
              () => ask(
                '${e.value} · ${selected.name}?',
                () => act(() => _mutate(g, e.key, member: selected)),
              ),
              danger: ['remove', 'ban', 'transfer'].contains(e.key),
            ),
      ];
    }
    // Filter only the names rendered below. Membership and management lists
    // remain independent of this local view.
    final query = _memberSearch.text.trim();
    final term = Folded(query).value.trim();
    final shown = query.isEmpty
        ? g.members
        : g.members
              .where(
                (m) => term.isNotEmpty && Folded(m.name).value.contains(term),
              )
              .toList(growable: false);
    return [
      Row(
        children: [
          Expanded(
            child: input(
              _memberSearch,
              t('Tìm tên thành viên', 'Find a member by name'),
              changed: (_) => change(() {}),
            ),
          ),
          if (_memberSearch.text.isNotEmpty)
            IconButton(
              tooltip: t('Xóa từ khóa', 'Clear search'),
              onPressed: busy || !live
                  ? null
                  : () => change(_memberSearch.clear),
              icon: const Icon(Icons.clear),
            ),
        ],
      ),
      Semantics(
        container: true,
        liveRegion: true,
        child: hint(
          _memberCount(shown.length, g.members.length, query.isNotEmpty),
        ),
      ),
      for (final m in shown)
        row(
          Icons.person_outline,
          m.name,
          '${_role(m.role)}${m.muted ? ' · ${t('Đã cấm nhắn', 'Restricted')}' : ''}',
          _can(g, 'remove', m) ? () => change(() => _member = m.id) : null,
        ),
      for (final m in g.banned)
        if (_can(g, 'unban', m))
          row(
            Icons.block,
            m.name,
            t('Bỏ chặn', 'Unban'),
            () => ask(
              '${t('Bỏ chặn', 'Unban')} ${m.name}?',
              () => act(() => _mutate(g, 'unban', member: m)),
            ),
          ),
    ];
  }

  List<Widget> _manage(TeamView g) {
    final sections = {
      'members': t('Thành viên', 'Members'),
      if (g.canInvite) 'invite': t('Mời', 'Invite'),
      if (g.role != 'member') 'review': t('Chờ duyệt', 'Requests'),
      if (_can(g, 'policy')) 'policy': t('Quyền', 'Permissions'),
      if (_can(g, 'rename')) 'edit': t('Chỉnh sửa', 'Edit'),
    };
    final active = sections.containsKey(_section) ? _section : 'members';
    return [
      options(sections, active, (v) {
        _section = v;
        _entry.clear();
        _candidate = null;
        _member = null;
      }),
      if (active == 'members') ..._members(g),
      if (active == 'invite') ..._invite(g),
      if (active == 'policy') ..._policies(g),
      if (active == 'review') ...[
        if (g.pending.isEmpty) hint(t('Chưa có yêu cầu.', 'No requests.')),
        for (final m in g.pending)
          box([
            heading(m.name),
            flow([
              action(
                Icons.check,
                t('Duyệt', 'Approve'),
                g.members.length >= 500
                    ? null
                    : () => act(() => _join('approve', target: m.id)),
              ),
              action(
                Icons.close,
                t('Từ chối', 'Reject'),
                () => act(() => _join('reject', target: m.id)),
              ),
            ]),
          ]),
      ],
      if (active == 'edit') ...[
        input(
          _entry,
          t('Tên hoặc mô tả mới', 'New name or description'),
          icon: Icons.edit_outlined,
          changed: (_) => change(() {}),
        ),
        flow([
          for (final e in {
            'rename': t('Đổi tên', 'Rename'),
            'description': t('Đổi mô tả', 'Edit description'),
            'avatar': t('Đổi ảnh', 'Change picture'),
          }.entries)
            action(
              Icons.edit_outlined,
              e.value,
              e.key != 'avatar' && _entry.text.trim().isEmpty
                  ? null
                  : () => act(() => _mutate(g, e.key)),
            ),
        ]),
      ],
    ];
  }

  @override
  List<Widget> contents() {
    if (!_info && room.isEmpty) return _creation();
    final g = demo ? _samples.team : _team;
    if (g == null)
      return [
        if (!busy)
          hint(
            t(
              'Không có thông tin nhóm được phép hiển thị.',
              'No authorized group information.',
            ),
          ),
      ];
    return [
      _summary(g),
      if (!_info)
        ..._manage(g)
      else ...[
        row(
          Icons.manage_accounts_outlined,
          t('Quản lý thành viên', 'Manage members'),
          t('Vai trò và lời mời', 'Roles and invitations'),
          () => go('S13', room),
        ),
        for (final line in g.events)
          Center(child: hint(copy.Copy(w.vi).groupNotice(line.kind, line.sender))),
        ..._members(g),
        if (_can(g, 'clear'))
          action(
            Icons.delete_sweep_outlined,
            t('Xóa toàn bộ lịch sử', 'Clear all history'),
            () => ask(
              t(
                'Xóa lịch sử cho cả nhóm?',
                'Clear history for the entire group?',
              ),
              () => act(() => _mutate(g, 'clear')),
            ),
            danger: true,
          ),
        action(
          Icons.logout,
          t('Rời nhóm', 'Leave group'),
          () => ask(
            g.role == 'owner'
                ? t(
                    'Rời và tự chuyển chủ theo thâm niên? Nhóm trống sẽ giải tán.',
                    'Leave and transfer ownership by seniority? Empty groups dissolve.',
                  )
                : t(
                    'Rời nhóm và mất quyền xem lịch sử?',
                    'Leave and lose access to history?',
                  ),
            () => act(() => _mutate(g, 'leave')),
          ),
          danger: true,
        ),
        if (_can(g, 'disband'))
          action(
            Icons.delete_forever_outlined,
            t('Giải tán nhóm', 'Dissolve group'),
            () => ask(
              t(
                'Giải tán nhóm? Mọi thành viên sẽ mất quyền truy cập.',
                'Dissolve group? All members will lose access.',
              ),
              () => act(() => _mutate(g, 'disband')),
            ),
            danger: true,
          ),
      ],
    ];
  }
}
