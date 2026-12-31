void checkEntryStep(
  String op,
  Map<String, Object> fields,
  Map<String, Object> result,
) {
  final purpose = fields['purpose'];
  final next = result['next'];
  switch (op) {
    case 'startAuth':
      if (next == (purpose == 'login' ? 'email' : 'sms')) return;
    case 'beginEdit':
      if (next == (purpose == 'change_phone' ? 'sms' : 'email')) return;
    case 'sendOTP':
    case 'checkOTP':
      final expected = switch ((purpose, fields['channel'])) {
        ('login', 'email') => 'pin',
        ('signup' || 'new_owner', 'sms') => 'email',
        ('signup' || 'new_owner', 'email') => 'profile',
        ('change_phone', 'sms') => 'edit',
        ('change_email' || 'change_open' || 'change_erase', 'email') => 'edit',
        _ => throw const FormatException(),
      };
      if (op == 'sendOTP' || next == expected) return;
    case 'claimQR':
      if (result['flow_id'] == fields['challenge_id'] && next == 'pin') return;
    case 'changeIdentity':
      if (result['revision'] == (fields['revision'] as int) + 1) return;
    case 'restartAccount':
      if (result['operation'] == fields['operation_id'] &&
          result['generation'] == (fields['generation'] as int) + 1) {
        return;
      }
    case 'restart':
      if (result['state'] == 'committed') {
        if (result.containsKey('receipt_id') &&
            result.containsKey('cutover_seq') &&
            result['generation'] == (fields['generation'] as int) + 1) {
          return;
        }
      } else if (result.length == 1 &&
          const {'eligible', 'lock_unknown', 'stopped', 'absent'}
              .contains(result['state'])) {
        return;
      }
    case 'register':
    case 'createQR':
    case 'approveQR':
    case 'cancelAuth':
    case 'unlock':
    case 'refreshLocked':
      return;
  }
  throw const FormatException();
}
