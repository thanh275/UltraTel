part of 'pane.dart';

// Isolated, invented artwork and labels. No fixture reaches a controller,
// transport, command, file, OS picker or account; no real IDs or QR codes.
extension _Illustrations on _Panel {
  _SampleData get _samples {
    if (!demo || w.client != null) throw StateError('illustration');
    return _SampleData(w.vi);
  }
}

class _SampleData {
  const _SampleData(this.vi);
  final bool vi;
  String t(String a, String b) => vi ? a : b;
  List<String> get names => [
    t('Bạn', 'You'),
    t('Mây', 'Cloud'),
    t('Sóng', 'Wave'),
    t('Trăng', 'Moon'),
    t('Lá', 'Leaf'),
  ];
  BookView get book => (
    enabled: true,
    revision: 1,
    restarted: false,
    contacts: [
      for (final i in [1, 2, 3, 4])
        (
          id: 'art$i',
          name: names[i],
          alias: null,
          device: null,
          deviceAllowed: false,
          room: 'art',
          canChat: true,
          canCall: true,
          by: '',
          selector: '',
          revision: 1,
        ),
    ],
  );
  List<MemberView> get candidates => [
    (id: 'art4', name: names[4], role: 'member', muted: false),
  ];
  TeamView get team => (
    id: 'art',
    name: t('Xưởng Màu', 'Color Studio'),
    description: t('Cùng vẽ những chuyến đi.', 'Sketches from our travels.'),
    self: 'self',
    role: 'owner',
    version: 1,
    canInvite: true,
    canCall: true,
    approval: true,
    history: false,
    switches: const {},
    members: [
      for (final i in [0, 1, 2, 3])
        (
          id: i == 0 ? 'self' : 'art$i',
          name: names[i],
          role: i == 0
              ? 'owner'
              : i == 1
              ? 'deputy'
              : 'member',
          muted: false,
        ),
    ],
    pending: candidates,
    banned: const [],
    events: [(kind: 'group.joined', sender: t('Mây', 'Cloud'))],
  );
  Usage get usage => const Usage(2400000000, 0, 10000000000, 1);
  List<LocalAsset> get assets => [
    (
      handle: 'art',
      kind: 'image',
      label: t('Bình minh.jpg', 'Dawn.jpg'),
      height: 1080,
      bytes: 1750000,
    ),
    (
      handle: 'film',
      kind: 'video',
      label: t('Qua đèo.mp4', 'Mountain pass.mp4'),
      height: 1080,
      bytes: 8200000,
    ),
  ];
  List<LibraryItem> get library => [
    for (final (i, name) in [
      assets.first.label,
      assets.last.label,
      t('Biển xanh.jpg', 'Blue sea.jpg'),
      t('Đồi cỏ.jpg', 'Grassland.jpg'),
    ].indexed)
      (
        reference: 'art',
        message: 'art$i',
        title: name,
        subtitle: i == 1 ? '00:28 · 8.2 MB' : '1.8 MB',
        kind: i == 1 ? 'video' : 'image',
        epoch: 1,
        version: 1,
        actions: const <ItemAction>{},
        removeForAll: false,
        album: null,
      ),
  ];
  Map<DateTime, List<HistoryItem>> get days => {
    for (final day in [18, 17])
      DateTime(2026, 6, day): [
        for (final i in [1, 2, 3])
          HistoryItem(
            'art$i',
            'art',
            i == 3 ? team.name : names[i],
            i == 2 ? 'video' : 'audio',
            i == 1 ? 'missed' : 'completed',
            i == 2 ? 'out' : 'in',
            i,
            i == 1 ? 0 : 69 * i,
            DateTime(2026, 6, day, 17 - i, 14),
            i == 3,
          ),
      ],
  };
  CallState call(bool group) => CallState(
    'art',
    'art',
    'video',
    'active',
    1,
    1,
    group,
    participants: [
      for (final m in team.members.take(group ? 4 : 2))
        Participant(m.id, m.role, m.role != 'member', false),
    ],
  );
  CallView get callView => (
    self: 'self',
    starter: 'self',
    speaker: 'art1',
    names: {for (final m in team.members) m.id: m.name},
    mic: true,
    camera: false,
    deviceNames: const {},
  );
  Panel get panel => Panel(
    [for (final m in team.members) Tile(m.id, m.id == 'art1', false)],
    2,
    0,
    1,
  );
  Widget art(ColorScheme colors) => DecoratedBox(
    decoration: BoxDecoration(
      gradient: LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [colors.primaryContainer, colors.primary],
      ),
    ),
    child: Center(
      child: Icon(Icons.landscape_rounded, color: colors.surface, size: 80),
    ),
  );
}
