import 'controller.dart';

const _maxSafe = 9007199254740991;
const _platforms = {'IP', 'AN', 'PA', 'TA', 'MC', 'WN', 'WB'};
const _states = {'active', 'locked', 'revoked', 'pending'};
const _rowKeys = {
  'id',
  'name',
  'platform',
  'os',
  'build',
  'last_seen',
  'ip',
  'state',
  'failures',
  'revision',
  'current',
  'locked',
  'revoked',
  'pending',
};
final _safeId = RegExp(r'^[A-Za-z0-9_-]{1,256}$');

Map<Object?, Object?> _object(
  Object? raw,
  Set<String> requiredKeys, [
  Set<String> optionalKeys = const {},
]) {
  if (raw is! Map<Object?, Object?> ||
      !requiredKeys.every(raw.containsKey) ||
      raw.keys.any(
        (key) =>
            key is! String ||
            (!requiredKeys.contains(key) && !optionalKeys.contains(key)),
      )) {
    throw const FormatException();
  }
  return raw;
}

String _text(Object? value) {
  if (value is! String || value.length > 512 || value.trim().isEmpty) {
    throw const FormatException();
  }
  var count = 0;
  for (final rune in value.runes) {
    if (++count > 256 ||
        rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        (rune >= 0xd800 && rune <= 0xdfff)) {
      throw const FormatException();
    }
  }
  return value;
}

String _id(Object? value) {
  if (value is! String || _safeId.firstMatch(value)?.end != value.length) {
    throw const FormatException();
  }
  return value;
}

int _integer(Object? value, {int minimum = 1}) {
  if (value is! int || value < minimum || value > _maxSafe) {
    throw const FormatException();
  }
  return value;
}

bool _flag(Object? value) {
  if (value is! bool) throw const FormatException();
  return value;
}

DateTime _time(Object? value) {
  final millis = _integer(value);
  if (millis > 8640000000000000) throw const FormatException();
  return DateTime.fromMillisecondsSinceEpoch(millis, isUtc: true);
}

List<Device> decodeDeviceList(Object? raw) {
  final items = _object(raw, const {'items'})['items'];
  if (items is! List<Object?>) throw const FormatException();
  final devices = <Device>[];
  final ids = <String>{};
  var hasCurrent = false;
  for (final item in items) {
    final row = _object(item, _rowKeys, const {'login_at', 'region'});
    final id = _id(row['id']);
    final platform = _text(row['platform']);
    final current = _flag(row['current']);
    final locked = _flag(row['locked']);
    final revoked = _flag(row['revoked']);
    final pending = _flag(row['pending']);
    final failures = _integer(row['failures'], minimum: 0);
    final state = revoked
        ? 'revoked'
        : locked
        ? 'locked'
        : pending
        ? 'pending'
        : 'active';
    if (!ids.add(id) ||
        !_platforms.contains(platform) ||
        _text(row['state']) != state ||
        pending && (current || failures == 0) ||
        (current && (hasCurrent || state != 'active'))) {
      throw const FormatException();
    }
    if (current) hasCurrent = true;
    devices.add(
      Device(
        id,
        _text(row['name']),
        _text(row['os']),
        _text(row['build']),
        _text(row['ip']),
        row.containsKey('region') ? _text(row['region']) : '',
        row.containsKey('login_at') ? _time(row['login_at']) : null,
        _time(row['last_seen']),
        _integer(row['revision']),
        failures,
        current,
        locked,
        revoked,
        pending,
        platform,
      ),
    );
  }
  if (!hasCurrent) throw const FormatException();
  return List<Device>.unmodifiable(devices);
}

Map<String, Object> encodeDeviceAction(
  String operation,
  String target,
  int expected,
  Action action,
  String? name,
) {
  _id(target);
  if (action != Action.rename && name != null) throw const FormatException();
  return Map<String, Object>.unmodifiable({
    'operation_id': _id(operation),
    'action': switch (action) {
      Action.lock => 'lock',
      Action.release => 'unlock',
      Action.revoke => 'revoke',
      Action.rename => 'rename',
      Action.revokeOthers => 'revoke_others',
    },
    'target_revision': _integer(expected),
    if (action == Action.rename) 'name': _text(name).trim(),
  });
}

void validateDeviceResult(Object? raw) {
  final result = _object(raw, const {'revision', 'state'});
  _integer(result['revision']);
  if (!_states.contains(_text(result['state']))) throw const FormatException();
}
