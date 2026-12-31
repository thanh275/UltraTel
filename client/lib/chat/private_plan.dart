import '../access/controller.dart' show Stamp;
import '../alerts/official_request.dart';
import '../groups/request.dart';
import '../inbox/conversation_request.dart';
import '../inbox/page_request.dart';
import '../messages/copy_request.dart';
import '../profile/request.dart';
import '../quota/usage_request.dart';
import '../retention/clear_request.dart';
import '../sync/history_request.dart';
import 'session_transfer.dart' show SessionRequest;

const _requiresKey = <String, bool>{
  'updateProfile': true,
  'saveSettings': true,
  'setPrivacy': true,
  'viewProfile': false,
  'officialFeed': false,
  'loadInbox': false,
  'setFlags': true,
  'chatHeader': false,
  'peekConversation': false,
  'copyMessage': true,
  'clearHistory': true,
  'pageHistory': false,
  'searchHistory': false,
  'createGroup': true,
  'previewGroup': false,
  'joinGroup': true,
  'groupAction': true,
  'quotaUsage': false,
};

bool isPrivateRequest(String op) => _requiresKey.containsKey(op);

SessionRequest privatePlan(
  Stamp stamp,
  String operation,
  Map<String, Object> fields,
  String? key,
  Object store,
  bool Function() live,
) {
  void check() {
    if (!stamp.valid || !live() || !stamp.valid) throw const FormatException();
  }

  try {
    check();
    final requiresKey = _requiresKey[operation];
    if (requiresKey == null || requiresKey != (key != null) ||
        (key != null && key.isEmpty)) {
      throw const FormatException();
    }
    final SessionRequest plan = switch (operation) {
      'updateProfile' || 'saveSettings' || 'setPrivacy' || 'viewProfile' =>
        profileRequest(operation, fields, key),
      'officialFeed' => officialRequest(fields, stamp.generation),
      'loadInbox' || 'peekConversation' when store is InboxProjector =>
        inboxRequest(stamp, operation, fields, store, live),
      'setFlags' || 'chatHeader' => conversationRequest(operation, fields, key),
      'copyMessage' => copyRequest(fields, key),
      'clearHistory' => clearRequest(fields, key),
      'pageHistory' || 'searchHistory' when store is HistoryProjector =>
        historyRequest(stamp, operation, fields, store, live),
      'createGroup' || 'previewGroup' || 'joinGroup' || 'groupAction' =>
        groupRequest(operation, fields, key),
      'quotaUsage' => usageRequest(fields, key),
      _ => throw const FormatException(),
    };
    check();
    if (plan.operation != operation) throw const FormatException();
    return plan;
  } catch (_) {
    throw const FormatException();
  }
}
