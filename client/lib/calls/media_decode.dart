import 'media.dart' show Lease, Quality;
import 'history_decode.dart' show decodeCallUtc;

const _maxInt = 9007199254740991;
const _routes = {'direct', 'relay', 'sfu', 'sfu-relay'};
const _heights = {0, 180, 360, 720};
final _nonSpace = RegExp(r'[^\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]');

Never _invalid() => throw const FormatException();

bool _validText(String text, int limit) {
  if (text.isEmpty || text.length > limit * 2) return false;
  var count = 0;
  for (final rune in text.runes) {
    if (++count > limit || rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        (rune >= 0xd800 && rune <= 0xdfff)) return false;
  }
  return true;
}

bool _publicText(String text) =>
    _validText(text, 192) && _nonSpace.hasMatch(text);

Lease decodeCallLease(Object? value, String call, int seat) {
  if (value is! Map<Object?, Object?> || value.length != 8) _invalid();
  final id = value['call'];
  final issuedSeat = value['seat'];
  final epoch = value['epoch'];
  final route = value['route'];
  final handle = value['handle'];
  final mic = value['mic'];
  final camera = value['camera'];
  if (id is! String || id != call || !_publicText(id) ||
      issuedSeat is! int || issuedSeat != seat || seat <= 0 ||
      seat > _maxInt || epoch is! int || epoch < seat || epoch > _maxInt ||
      route is! String || !_routes.contains(route) ||
      handle is! String || !_validText(handle, 4096) ||
      mic is! bool || camera is! bool) _invalid();
  final until = decodeCallUtc(value['until']);
  return Lease(id, handle, route, issuedSeat, epoch, until, mic, camera);
}

Quality decodeCallQuality(Object? value) {
  if (value is! Map<Object?, Object?> || value.length != 2) _invalid();
  final height = value['height'];
  final weak = value['weak'];
  if (height is! int || !_heights.contains(height) || weak is! bool) {
    _invalid();
  }
  return Quality(height, weak);
}

List<String> decodeCallTracks(Object? value, List<String> requested) {
  if (value is! Map<Object?, Object?> || value.length != 1) _invalid();
  final visible = value['visible'];
  if (visible is! List<Object?> || visible.length > 10) _invalid();
  final remaining = <String>{};
  for (final id in requested) {
    if (!_publicText(id) || !remaining.add(id)) _invalid();
  }
  final tracks = <String>[];
  for (final id in visible) {
    if (id is! String || !remaining.remove(id)) _invalid();
    tracks.add(id);
  }
  return List<String>.unmodifiable(tracks);
}
