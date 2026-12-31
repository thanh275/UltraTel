Map<String, Object> decodeEntry(String op, Object? json) {
  try {
    if (json is! Map) throw const FormatException();
    final (requiredFields, optionalFields) = switch (op) {
      'startAuth' => (
        {'flow_id', 'next', 'expires_at'},
        {'retry_at'},
      ),
      'beginEdit' => (
        {'flow_id', 'next', 'expires_at', 'retry_at', 'challenge_id'},
        <String>{},
      ),
      'sendOTP' => (
        {'challenge_id', 'expires_at', 'retry_at'},
        <String>{},
      ),
      'checkOTP' => ({'next', 'revision'}, <String>{}),
      'changeIdentity' => ({'revision', 'state'}, <String>{}),
      'register' => ({'state'}, {'account_id', 'generation'}),
      'createQR' => ({'challenge_id', 'expires_at'}, <String>{}),
      'approveQR' || 'cancelAuth' => ({'state'}, <String>{}),
      'claimQR' => ({'flow_id', 'next'}, <String>{}),
      'unlock' => (
        {'state', 'server_time', 'control_revision'},
        {'locked_until', 'epoch', 'generation', 'pin_epoch'},
      ),
      'restart' => ({'state'}, {'receipt_id', 'generation', 'cutover_seq'}),
      'refreshLocked' => (
        {'state', 'control_revision', 'server_time'},
        {'locked_until'},
      ),
      'restartAccount' => (
        {'receipt', 'cutoverSeq', 'generation', 'account', 'operation', 'device'},
        <String>{},
      ),
      _ => throw const FormatException(),
    };
    const integers = {
      'expires_at', 'retry_at', 'revision', 'generation', 'locked_until',
      'epoch', 'server_time', 'control_revision', 'pin_epoch', 'cutover_seq',
      'cutoverSeq',
    };
    final result = <String, Object>{};
    for (final entry in json.entries) {
      final key = entry.key;
      final value = entry.value;
      if (key is! String ||
          (!requiredFields.contains(key) && !optionalFields.contains(key)) ||
          result.containsKey(key)) {
        throw const FormatException();
      }
      if (integers.contains(key)) {
        if (value is! int || value < 1 || value > 9007199254740991) {
          throw const FormatException();
        }
        result[key] = value;
      } else {
        if (value is! String || value.length > 512 || value.trim().isEmpty) {
          throw const FormatException();
        }
        if (op == 'beginEdit' && key == 'challenge_id' &&
            !RegExp(r'^[A-Za-z0-9_-]{1,96}$').hasMatch(value)) {
          throw const FormatException();
        }
        var count = 0;
        for (final scalar in value.runes) {
          if (++count > 256 ||
              scalar < 0x20 ||
              (scalar >= 0x7f && scalar <= 0x9f) ||
              (scalar >= 0xd800 && scalar <= 0xdfff)) {
            throw const FormatException();
          }
        }
        result[key] = value;
      }
    }
    if (!requiredFields.every(result.containsKey)) {
      throw const FormatException();
    }
    final state = result['state'];
    final next = result['next'];
    final valid = switch (op) {
      'startAuth' || 'beginEdit' => next == 'sms' || next == 'email',
      'checkOTP' => const {'email', 'profile', 'pin', 'edit'}.contains(next),
      'claimQR' => next == 'pin',
      'changeIdentity' => state == 'committed',
      'register' =>
        (state == 'pending' || state == 'committed') &&
            result.containsKey('account_id') == (state == 'committed') &&
            result.containsKey('generation') == (state == 'committed'),
      'unlock' =>
        const {
          'open', 'timed', 'locked', 'revoked', 'wrong', 'start_over',
          'unavailable',
        }.contains(state) &&
            result.containsKey('epoch') == (state == 'open') &&
            result.containsKey('generation') == (state == 'open') &&
            result.containsKey('pin_epoch') == (state == 'open'),
      'refreshLocked' =>
        const {'pin', 'timed', 'remote', 'revoked'}.contains(state),
      _ => true,
    };
    if (!valid) throw const FormatException();
    if (op == 'unlock' || op == 'refreshLocked') {
      if (result.containsKey('locked_until') != (state == 'timed') ||
          (state == 'timed' &&
              (result['locked_until'] as int) <= (result['server_time'] as int))) {
        throw const FormatException();
      }
    }
    return Map<String, Object>.unmodifiable(result);
  } catch (_) {
    throw const FormatException();
  }
}
