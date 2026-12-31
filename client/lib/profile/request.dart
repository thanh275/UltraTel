import 'dart:convert';

import 'controller.dart';

typedef ProfileRequest = ({
  String operation,
  String? resource,
  Map<String, String> query,
  String? body,
  Object Function(Object? json) decode,
});

final _reference = RegExp(r'^[A-Za-z0-9_-]{1,256}$');

ProfileRequest profileRequest(
  String operation,
  Map<String, Object> fields,
  String? key,
) {
  final data = Map<String, Object>.of(fields);
  if (operation == 'viewProfile') {
    final id = data['id'];
    if (key != null ||
        data.length != 1 ||
        id is! String ||
        !_reference.hasMatch(id) ||
        const {'settings', 'edits', 'privacy'}.contains(id)) {
      throw const FormatException();
    }
    return (
      operation: operation,
      resource: id,
      query: const <String, String>{},
      body: null,
      decode: (Object? json) {
        const strings = {
          'profile_ref', 'name', 'username', 'phone', 'avatar', 'bio',
          'last_seen', 'qr',
        };
        if (json is! Map<Object?, Object?> ||
            json['profile_ref'] != id ||
            !json.containsKey('name')) {
          throw const FormatException();
        }
        final result = <String, Object>{};
        for (final entry in json.entries) {
          final name = entry.key;
          final value = entry.value;
          if (name is! String ||
              (name == 'online'
                  ? value is! bool
                  : !strings.contains(name) || value is! String || value.isEmpty)) {
            throw const FormatException();
          }
          result[name] = value!;
        }
        return Map<String, Object>.unmodifiable(result);
      },
    );
  }

  final revision = data['revision'];
  if (key == null ||
      key.isEmpty ||
      revision is! int ||
      revision < 0 ||
      revision > 9007199254740990) {
    throw const FormatException();
  }

  int receipt(Object? json) {
    if (json is! Map<Object?, Object?> || json.length != 2) {
      throw const FormatException();
    }
    final event = json['event_id'];
    final next = json['revision'];
    if (event is! String || event.isEmpty || next is! int || next != revision + 1) {
      throw const FormatException();
    }
    return next;
  }

  final Object Function(Object?) decode;
  switch (operation) {
    case 'updateProfile':
      bool visible(Object? value) =>
          value is String &&
          value.trim().isNotEmpty &&
          !RegExp(r'[\p{Cc}\p{Cs}]', unicode: true).hasMatch(value) &&
          RegExp(r'[^\s\p{Cf}\p{Z}]', unicode: true).hasMatch(value);
      final name = data['name'];
      final username = data['username'];
      const allowed = {'name', 'username', 'revision', 'bio', 'avatar', 'clear_bio'};
      if (key.length > 512 ||
          !key.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44) ||
          !data.keys.every(allowed.contains) ||
          name is! String ||
          !visible(name) ||
          name.trim() != name ||
          username is! String ||
          !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(username) ||
          const {'admin', 'support', 'ultratel'}.contains(username.toLowerCase()) ||
          (data.containsKey('clear_bio') &&
              (!identical(data['clear_bio'], true) || data.containsKey('bio'))) ||
          (data.containsKey('bio') && !visible(data['bio'])) ||
          (data.containsKey('avatar') && !visible(data['avatar']))) {
        throw const FormatException();
      }
      decode = (json) {
        if (json is! Map<Object?, Object?> || !visible(json['event_id'])) {
          throw const FormatException();
        }
        return receipt(json);
      };
      break;
    case 'saveSettings':
      final theme = data['theme'];
      final locale = data['locale'];
      final size = data['size'];
      final wallpaper = data['wallpaper'];
      if (data.length != (data.containsKey('wallpaper') ? 5 : 4) ||
          theme is! String ||
          !const {'light', 'dark', 'system'}.contains(theme) ||
          locale is! String ||
          !const {'vi', 'en', 'system'}.contains(locale) ||
          size is! int ||
          size < 1 ||
          size > 5 ||
          (wallpaper != null && (wallpaper is! String || wallpaper.isEmpty))) {
        throw const FormatException();
      }
      decode = (json) => Appearance(
        theme,
        locale,
        wallpaper as String? ?? '',
        FontChoice.values[size - 1],
        receipt(json),
      );
      break;
    case 'setPrivacy':
      const knownFields = {
        'phone', 'username', 'avatar', 'bio', 'online', 'last', 'read',
        'message', 'call', 'invite',
      };
      final field = data['field'];
      final audience = data['audience'];
      final peer = data['peer'];
      final hasPeer = data.containsKey('peer');
      if (data.length != (hasPeer ? 7 : 5) ||
          field is! String ||
          !knownFields.contains(field) ||
          audience is! String ||
          !const {'everyone', 'contacts', 'nobody'}.contains(audience) ||
          hasPeer != data.containsKey('blocked') ||
          (hasPeer &&
              (peer is! String ||
                  !_reference.hasMatch(peer) ||
                  data['blocked'] is! bool))) {
        throw const FormatException();
      }
      final seen = <String>{};
      for (final name in const ['allow', 'deny']) {
        final refs = data[name];
        if (refs is! List<String>) throw const FormatException();
        final snapshot = <String>[];
        for (final ref in refs) {
          if (!_reference.hasMatch(ref) || !seen.add(ref)) {
            throw const FormatException();
          }
          snapshot.add(ref);
        }
        data[name] = snapshot;
      }
      decode = receipt;
      break;
    default:
      throw const FormatException();
  }
  return (
    operation: operation,
    resource: null,
    query: const <String, String>{},
    body: jsonEncode(data),
    decode: decode,
  );
}
