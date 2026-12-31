part of 'pane.dart';

// Filter the two visible labels independently. Never inspect the person record
// here or combine the end of a nickname with the start of an account name.
bool _matchesContactName(String term, String primary, String secondary) =>
    term.isNotEmpty &&
    (Folded(primary).value.contains(term) ||
        secondary.isNotEmpty && Folded(secondary).value.contains(term));

class _Directory extends _Panel {
  late final search = field(), alias = field();
  String _by = 'username';
  BookView? _book;
  PersonView? _person;
  Map<String, Object>? _profile;
  DirectoryPort? get directory => port<DirectoryPort>();
  @override
  Future<void> load() async {
    _book = null;
    _close();
    if (directory == null) throw FeatureIssue.unavailable;
    final data = require(await directory!.directory(session));
    if (data.revision < 0) throw FeatureIssue.denied;
    _book = data;
    if (room.isNotEmpty) {
      final matches = data.contacts.where((p) => p.room == room);
      if (matches.length == 1) await _open(matches.single);
    }
  }

  void _close() {
    _profile = null;
    _person = null;
    alias.clear();
  }

  @override
  bool get nested => _person != null;
  @override
  bool popLocal() {
    if (_person == null) return false;
    change(_close);
    return true;
  }

  @override
  void release() {
    _book = null;
    _profile = null;
    _person = null;
  }

  String _name(PersonView p) => demo
      ? p.name
      : client.base.chat.contacts.display(
          p.alias,
          p.device,
          p.name,
          p.deviceAllowed,
        );
  Future<void> _open(PersonView p) async {
    _close();
    final details = require(await client.base.chat.profile.viewProfile(p.id));
    _person = p;
    _profile = details;
    alias.text = p.alias ?? '';
  }

  Future<void> _lookup({bool scan = false}) async {
    _close();
    final by = scan ? 'qr' : _by;
    final selector = scan
        ? await require(directory).scanContact(session)
        : search.text.trim();
    if (!live || selector == null || selector.isEmpty) return;
    final result = require(
      await client.base.chat.contacts.lookup(by, selector, operation()),
    );
    final id = result['profile_ref'], name = result['name'];
    if (id is! String || id.isEmpty || name is! String || name.isEmpty)
      throw FeatureIssue.denied;
    final matches = _book?.contacts.where((p) => p.id == id);
    if (matches != null && matches.isNotEmpty) {
      await _open(matches.single);
      return;
    }
    _person = (
      id: id,
      name: name,
      alias: null,
      device: null,
      deviceAllowed: false,
      room: null,
      canChat: false,
      canCall: false,
      by: by,
      selector: selector,
      revision: 0,
    );
    _profile = result;
  }

  Future<void> _save(PersonView p) async {
    String? sealed;
    if (alias.text.trim() != (p.alias ?? '')) {
      sealed = require(
        await require(directory).sealAlias(session, p.id, alias.text.trim()),
      );
      if (sealed.isEmpty) throw FeatureIssue.denied;
    }
    check(
      await client.base.chat.contacts.addContact(
        p.id,
        p.by,
        p.selector,
        sealed,
        p.revision,
        operation(),
      ),
    );
    _close();
    search.clear();
    if (directory != null) {
      await load();
    }
    feedback(
      t(
        'Liên hệ đã được xác nhận cho riêng bạn.',
        'Contact confirmed for you only.',
      ),
    );
  }

  Future<void> _block(PersonView p) async {
    // Preserve policy, exceptions and version. Never synthesize an audience.
    final rule = require(
      await require(directory).blockingPolicy(session, p.id),
    );
    final rev = require(
      await client.base.chat.profile.updatePrivacy(
        rule.field,
        rule.audience,
        rule.allow,
        rule.deny,
        rule.revision,
        operation(),
        blockPeer: p.id,
        block: true,
      ),
    );
    check(rev > rule.revision);
    _close();
    _book = null;
    client.base.drop(p.room ?? '');
  }

  Future<void> _consent(BookView b) async {
    if (b.restarted && !b.enabled) throw FeatureIssue.denied;
    final ok = await client.base.chat.contacts.setConsent(
      !b.enabled,
      b.revision,
      operation(),
      restarted: b.restarted,
      explicit: true,
    );
    require(_book);
    _book = null;
    if (!ok) {
      feedback(
        t(
          'Chưa xác nhận đồng bộ. Kiểm tra quyền Danh bạ trong Cài đặt hệ thống rồi tải lại.',
          'Sync not confirmed. Check Contacts permission in system settings and reload.',
        ),
        failed: true,
      );
      return;
    }
    await load();
  }

  String? _lastSeen(Object? value) {
    if (value is! String) return null;
    final match = RegExp(
      r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?Z$',
    ).firstMatch(value);
    if (match == null) return null;
    final utc = DateTime.tryParse(value);
    if (utc == null ||
        utc.year <= 1 ||
        utc.year != int.parse(match[1]!) ||
        utc.month != int.parse(match[2]!) ||
        utc.day != int.parse(match[3]!) ||
        utc.hour != int.parse(match[4]!) ||
        utc.minute != int.parse(match[5]!) ||
        utc.second != int.parse(match[6]!) ||
        utc.isAfter(DateTime.now())) {
      return null;
    }
    final local = utc.toLocal();
    final formats = MaterialLocalizations.of(context);
    final date = formats.formatMediumDate(local);
    final time = formats.formatTimeOfDay(
      TimeOfDay.fromDateTime(local),
      alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
    );
    return '${t('Lần cuối', 'Last seen')}: $date $time';
  }

  List<Widget> _card(PersonView p) {
    final detail = _profile!;
    final lastSeen = detail['online'] != true
        ? _lastSeen(detail['last_seen'])
        : null;
    final known = _book?.contacts.any((v) => v.id == p.id) == true;
    return [
      box([
        heading(_name(p)),
        if (!known) hint(t('Chưa kết bạn', 'Not in contacts')),
        for (final k in ['username', 'phone', 'bio'])
          if (detail[k] is String)
            Text('${k == 'username' ? '@' : ''}${detail[k]}'),
        if (detail['online'] == true) hint(t('Đang hoạt động', 'Online')),
        if (lastSeen != null) hint(lastSeen),
        if (p.room != null)
          flow([
            if (p.canChat)
              action(
                Icons.chat_bubble_outline,
                t('Nhắn tin', 'Message'),
                () => go('S08', p.room!),
                main: true,
              ),
            if (p.canCall)
              action(
                Icons.call_outlined,
                t('Gọi', 'Call'),
                () => go('S16', p.room!),
              ),
          ]),
        if (directory != null)
          input(
            alias,
            t('Tên gợi nhớ riêng', 'Private nickname'),
            icon: Icons.edit_outlined,
          ),
        if (p.selector.isNotEmpty && p.revision >= 0)
          action(
            Icons.person_add_alt,
            known
                ? t('Lưu tên', 'Save name')
                : t('Thêm danh bạ', 'Add contact'),
            known && directory == null ? null : () => act(() => _save(p)),
            main: true,
          ),
        if (directory != null)
          action(
            Icons.block,
            t('Chặn', 'Block'),
            () => ask(
              t(
                'Chặn liên hệ này? Lịch sử vẫn được giữ.',
                'Block this person? History will be kept.',
              ),
              () => act(() => _block(p)),
            ),
            danger: true,
          ),
        action(Icons.arrow_back, t('Về danh bạ', 'Back to contacts'), back),
      ]),
    ];
  }

  String _contactSummary(int total, int shown, bool filtering) {
    if (total == 0) {
      return t(
        'Danh bạ trống. Tra cứu tên người dùng hoặc quét QR để thêm liên hệ.',
        'No contacts yet. Look up a username or scan a QR code to add someone.',
      );
    }
    if (shown == 0) {
      return t(
        'Không có tên phù hợp. Thử nhập một phần tên hoặc xóa từ khóa.',
        'No matching names. Try part of a name or clear the search.',
      );
    }
    final count = t(
      '$total liên hệ',
      total == 1 ? '1 contact' : '$total contacts',
    );
    return filtering
        ? t('Hiển thị $shown trong số $count', 'Showing $shown of $count')
        : count;
  }

  @override
  List<Widget> contents() {
    if (_person case final p?) return _card(p);
    final book = demo ? _samples.book : _book;
    final query = search.text.trim();
    final term = Folded(query).value.trim();
    final people = <(PersonView, String, String)>[];
    for (final p in book?.contacts ?? const <PersonView>[]) {
      final primary = _name(p);
      final secondary = p.alias == null ? '' : p.name;
      if (query.isEmpty || _matchesContactName(term, primary, secondary)) {
        people.add((p, primary, secondary));
      }
    }
    return [
      Row(
        children: [
          Expanded(
            child: input(
              search,
              t('Tìm hoặc tra cứu', 'Search or look up'),
              changed: (_) => change(() {}),
              submit: () => act(_lookup),
            ),
          ),
          if (search.text.isNotEmpty)
            IconButton(
              tooltip: t('Xóa từ khóa', 'Clear search'),
              onPressed: busy || !live ? null : () => change(search.clear),
              icon: const Icon(Icons.clear),
            ),
        ],
      ),
      options(
        {
          'username': t('Tên người dùng', 'Username'),
          'phone': t('Số điện thoại', 'Phone'),
          'qr': t('Liên kết QR', 'QR link'),
        },
        _by,
        (b) => _by = b,
      ),
      flow([
        action(
          Icons.person_search_outlined,
          t('Tra cứu', 'Look up'),
          query.isEmpty ? null : () => act(_lookup),
          main: true,
        ),
        action(
          Icons.qr_code_scanner,
          t('Quét QR', 'Scan QR'),
          directory == null && !demo
              ? null
              : () => act(() => _lookup(scan: true)),
        ),
        action(
          Icons.group_add_outlined,
          t('Tạo hoặc vào nhóm', 'Create or join group'),
          () => go('S13', ''),
        ),
      ]),
      if (book != null) ...[
        if (book.restarted && !book.enabled)
          row(
            Icons.settings_outlined,
            t('Cài đặt danh bạ', 'Contact settings'),
            '',
            () => go('S18', ''),
          )
        else
          row(
            Icons.sync,
            t('Đồng bộ danh bạ', 'Sync contacts'),
            book.enabled ? t('Đã bật', 'On') : t('Đã tắt', 'Off'),
            () => ask(
              book.enabled
                  ? t('Dừng đồng bộ?', 'Stop syncing?')
                  : t(
                      'Cho phép so khớp số và tự thêm liên hệ một chiều?',
                      'Allow number matching and one-way contact additions?',
                    ),
              () => act(() => _consent(book)),
            ),
          ),
        Semantics(
          container: true,
          liveRegion: true,
          child: hint(
            _contactSummary(
              book.contacts.length,
              people.length,
              query.isNotEmpty,
            ),
          ),
        ),
        for (final (p, primary, secondary) in people)
          row(
            Icons.person_outline,
            primary,
            secondary,
            () => act(() => _open(p)),
            hold: () => act(() => _open(p)),
            end: p.canCall && p.room != null
                ? IconButton(
                    tooltip: t('Gọi', 'Call'),
                    onPressed: demo || busy ? null : () => go('S16', p.room!),
                    icon: const Icon(Icons.call_outlined),
                  )
                : null,
          ),
      ] else if (!busy)
        hint(
          t(
            'Chưa tải được danh bạ. Vẫn có thể tra cứu thủ công.',
            'Contacts unavailable. Manual lookup is still available.',
          ),
        ),
    ];
  }
}
