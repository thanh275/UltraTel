import 'dart:convert';

const _schemas = <String, String>{
  'startAuth': 'operation_id purpose/login,signup,new_owner phone platform/IP,AN,PA,TA,MC,WN,WB device_public_id',
  'sendOTP': 'operation_id flow_id purpose/login,signup,new_owner,change_phone,change_email,change_open,change_erase channel/sms,email destination_ref?',
  'checkOTP': 'operation_id flow_id purpose/login,signup,new_owner,change_phone,change_email,change_open,change_erase channel/sms,email challenge_id proof/p',
  'register': 'operation_id flow_id display_name username credential_envelopes/p invite_ref?',
  'createQR': 'operation_id platform/MC,WN,WB device_public_id binding',
  'approveQR': 'operation_id challenge_id binding decision',
  'claimQR': 'operation_id challenge_id binding proof/p',
  'cancelAuth': 'operation_id flow_id',
  'unlock': 'operation_id flow_id? revision/i proof/p',
  'restart': 'operation_id generation/i protected_authorization/p',
  'beginEdit': 'operation_id purpose/change_phone,change_email,change_open,change_erase proof/p revision/i target_ref?',
  'changeIdentity': 'operation_id flow_id purpose/change_phone,change_email,change_open,change_erase revision/i proof/p credential_envelopes?/p',
  'refreshLocked': 'operation_id',
  'restartAccount': 'operation_id generation/i protected_authorization/p',
};

Object _checkedValue(Object? value, String rule) {
  if (rule == 'i') {
    if (value is! int || value < 1 || value > 9007199254740991) {
      throw const FormatException();
    }
    return value;
  }
  final limit = rule == 'p' ? 8192 : 256;
  if (value is! String || value.length > limit * 2 || value.trim().isEmpty) {
    throw const FormatException();
  }
  var count = 0;
  for (final rune in value.runes) {
    if (++count > limit || rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        (rune >= 0xd800 && rune <= 0xdfff)) {
      throw const FormatException();
    }
  }
  if (rule.isNotEmpty && rule != 'p' && !rule.split(',').contains(value)) {
    throw const FormatException();
  }
  return value;
}

String encodeEntry(String op, String key, Map<String, Object> fields) {
  try {
    final schema = _schemas[op];
    if (schema == null || key.isEmpty || key.length > 256) {
      throw const FormatException();
    }
    for (final unit in key.codeUnits) {
      if (unit < 0x21 || unit > 0x7e || unit == 0x2c) {
        throw const FormatException();
      }
    }
    final rules = <String, String>{};
    final requiredFields = <String>{};
    for (final spec in schema.split(' ')) {
      final parts = spec.split('/');
      final optional = parts.first.endsWith('?');
      final name = optional
          ? parts.first.substring(0, parts.first.length - 1)
          : parts.first;
      rules[name] = parts.length == 2 ? parts.last : '';
      if (!optional) requiredFields.add(name);
    }
    final checked = <String, Object>{};
    for (final entry in fields.entries) {
      final name = entry.key;
      final rule = rules.remove(name);
      if (rule == null) throw const FormatException();
      checked[name] = _checkedValue(entry.value, rule);
      requiredFields.remove(name);
    }
    if (requiredFields.isNotEmpty || checked['operation_id'] != key) {
      throw const FormatException();
    }
    if (op == 'startAuth' && checked['purpose'] != 'login' &&
        !const {'IP', 'AN', 'PA', 'TA'}.contains(checked['platform'])) {
      throw const FormatException();
    }
    if ((op == 'sendOTP' || op == 'checkOTP') &&
        checked['purpose'] == 'login' && checked['channel'] != 'email') {
      throw const FormatException();
    }
    if (op == 'changeIdentity') {
      final needsCredentials = const {'change_open', 'change_erase'}
          .contains(checked['purpose']);
      if (checked.containsKey('credential_envelopes') != needsCredentials ||
          (checked['revision'] as int) >= 9007199254740991) {
        throw const FormatException();
      }
    }
    final encoded = jsonEncode(checked);
    if (utf8.encode(encoded).length > 65536) throw const FormatException();
    return encoded;
  } catch (_) {
    throw const FormatException();
  }
}
