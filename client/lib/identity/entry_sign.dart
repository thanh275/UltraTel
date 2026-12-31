typedef EntryProof = ({
  String device,
  String? session,
  String? flow,
  String? receipt,
  bool Function() current,
});
/// Signers must bind PATCH for changeIdentity and POST for every other operation.
typedef EntrySigner = EntryProof? Function(String op, Uri uri, String body, String key);

const Map<String, String> entryPaths = {
  'startAuth': '/v1/auth/start',
  'sendOTP': '/v1/auth/otp/send',
  'checkOTP': '/v1/auth/otp/check',
  'register': '/v1/auth/register',
  'createQR': '/v1/auth/qr',
  'approveQR': '/v1/auth/qr/approve',
  'claimQR': '/v1/auth/qr/claim',
  'cancelAuth': '/v1/auth/cancel',
  'unlock': '/v1/access/unlock',
  'restart': '/v1/account/restarts',
  'beginEdit': '/v1/profile/edits',
  'changeIdentity': '/v1/profile',
  'refreshLocked': '/v1/access/control',
  'restartAccount': '/v1/account/restarts/commit',
};

String _checkedHeader(String value, [int limit = 8192]) {
  if (value.isEmpty || value.length > limit) throw const FormatException();
  for (final unit in value.codeUnits) {
    if (unit < 0x21 || unit > 0x7e || unit == 0x2c) {
      throw const FormatException();
    }
  }
  return value;
}

Map<String, String> entryHeaders(
  String op, String key, bool hasFlowId, EntryProof proof,
) {
  try {
    if (!proof.current()) throw const FormatException();
    final expected = switch (op) {
      'startAuth' || 'createQR' || 'claimQR' => (false, false, false),
      'sendOTP' || 'checkOTP' || 'register' || 'cancelAuth' => (false, true, false),
      'approveQR' || 'beginEdit' || 'refreshLocked' => (true, false, false),
      'changeIdentity' when hasFlowId => (true, true, false),
      'unlock' => (!hasFlowId, hasFlowId, false),
      'restart' || 'restartAccount' => (false, false, true),
      _ => throw const FormatException(),
    };
    final session = proof.session;
    final flow = proof.flow;
    final receipt = proof.receipt;
    if ((session != null, flow != null, receipt != null) != expected) {
      throw const FormatException();
    }
    final headers = Map<String, String>.unmodifiable({
      'Content-Type': 'application/json',
      'Idempotency-Key': _checkedHeader(key, 256),
      'Accept': 'application/json',
      'Cache-Control': 'no-store',
      'X-Device-Proof': _checkedHeader(proof.device),
      if (session != null) 'Authorization': ['Bearer', _checkedHeader(session)].join(' '),
      if (flow != null) 'X-Flow-Proof': _checkedHeader(flow),
      if (receipt != null) 'X-Operation-Proof': _checkedHeader(receipt),
    });
    if (!proof.current()) throw const FormatException();
    return headers;
  } catch (_) {
    throw const FormatException();
  }
}
