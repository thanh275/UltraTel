import '../chat/session.dart';

enum Section {
  profileQR,
  account,
  privacy,
  devices,
  notifications,
  appearance,
  language,
  about,
  logout,
}

enum FontChoice { small, medium, large, veryLarge, system }

final class Appearance {
  final String theme, language, wallpaper;
  final FontChoice size;
  final int revision;
  const Appearance(
    this.theme,
    this.language,
    this.wallpaper,
    this.size,
    this.revision,
  );
  String locale(String system) => language == 'system'
      ? (system.split(RegExp('[-_]')).first.toLowerCase() == 'vi' ? 'vi' : 'en')
      : language;
  bool dark(bool systemDark) =>
      theme == 'system' ? systemDark : theme == 'dark';
}

final class ProfileController {
  final ChatSession session;
  ProfileController(this.session);
  List<Section> settingsMenu() {
    return session.open ? Section.values : const [];
  }

  Future<bool> confirmLogout(
    bool confirmed,
    Future<bool> Function() revoke,
  ) async {
    if (!confirmed || !session.open) return false;
    return revoke(); // A3 revokes the authenticated session and invokes the guard.
  }

  Future<Appearance?> saveSettings(Appearance value, String op) async {
    final result = await session.submit<Appearance>('saveSettings', {
      'theme': value.theme,
      'locale': value.language,
      if (value.wallpaper.isNotEmpty) 'wallpaper': value.wallpaper,
      'size': value.size.index + 1,
      'revision': value.revision,
    }, id: op);
    return result != null && result.revision > value.revision && session.open
        ? result
        : null;
  }

  Future<int?> saveProfile(
    String name,
    String username,
    String bio,
    String avatar,
    int version,
    String op, {
    bool clearBio = false,
  }) async {
    const reserved = {'admin', 'support', 'ultratel'};
    if ((clearBio && bio.isNotEmpty) ||
        name.trim().isEmpty ||
        !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(username) ||
        reserved.contains(username.toLowerCase())) {
      return null;
    }
    return session.submit<int>('updateProfile', {
      'name': name.trim(),
      'username': username,
      'revision': version,
      if (clearBio) 'clear_bio': true,
      if (bio.isNotEmpty) 'bio': bio,
      if (avatar.isNotEmpty) 'avatar': avatar,
    }, id: op);
  }

  Future<int?> updatePrivacy(
    String field,
    String audience,
    Set<String> allow,
    Set<String> deny,
    int version,
    String op, {
    String? blockPeer,
    bool? block,
  }) async {
    const fields = {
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
    };
    const audiences = {'everyone', 'contacts', 'nobody'};
    bool invalidPeer(String peer) => peer.isEmpty || peer.trim() != peer;

    if (!fields.contains(field) ||
        !audiences.contains(audience) ||
        allow.any(invalidPeer) ||
        deny.any(invalidPeer) ||
        allow.intersection(deny).isNotEmpty ||
        ((blockPeer == null) != (block == null)) ||
        (blockPeer != null && invalidPeer(blockPeer))) {
      return null;
    }
    return session.submit<int>('setPrivacy', {
      'field': field,
      'audience': audience,
      'allow': allow.toList()..sort(),
      'deny': deny.toList()..sort(),
      'revision': version,
      if (blockPeer != null) 'peer': blockPeer,
      if (block != null) 'blocked': block,
    }, id: op);
  }

  Future<Map<String, Object>?> viewProfile(String peer) async {
    final user = await session.submit<Map<String, Object>>('viewProfile', {
      'id': peer,
    }, write: false);
    if (user == null || !session.open) return null;
    const allowed = {
      'name',
      'username',
      'phone',
      'avatar',
      'bio',
      'online',
      'last_seen',
      'qr',
    };
    return {
      for (final e in user.entries)
        if (allowed.contains(e.key)) e.key: e.value,
    };
  }
}
