import '../chat/session_transfer.dart';
import 'controller.dart' show Usage;

SessionRequest usageRequest(Map<String, Object> fields, String? key) {
  if (fields.isNotEmpty || key != null) throw const FormatException();
  return (
    operation: 'quotaUsage',
    resource: null,
    query: const <String, String>{},
    body: '{}',
    decode: (Object? json) {
      if (json is! Map<Object?, Object?> || json.length != 4) {
        throw const FormatException();
      }
      int read(String name) {
        final value = json[name];
        if (value is! int || value < 0 || value > 9007199254740991) {
          throw const FormatException();
        }
        return value;
      }

      final revision = read('revision');
      if (revision == 0) throw const FormatException();
      return Usage(read('used'), read('held'), read('limit'), revision);
    },
  );
}
