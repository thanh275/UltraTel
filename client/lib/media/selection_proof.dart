import 'controller.dart';

final class EncodingProof {
  final Selection input;
  final Prepared output;
  final int sourceHeight, renderedHeight;
  final bool privateCapture, verified, originalPreserved, editsApplied;
  const EncodingProof(
    this.input,
    this.output,
    this.sourceHeight,
    this.renderedHeight,
    this.privateCapture,
    this.verified,
    this.originalPreserved,
    this.editsApplied,
  );
}

bool _clean(String value) =>
    value.isNotEmpty && value == value.trim() &&
    !RegExp(r'[\x00-\x1f\x7f]').hasMatch(value);

Selection freezeSelection(Selection s) {
  if (!_clean(s.handle) ||
      !const {'image', 'video', 'file', 'voice'}.contains(s.kind)) {
    throw ArgumentError('Invalid media selection');
  }
  final edits = List<Edit>.unmodifiable(s.edits);
  if (s.kind != 'image' && edits.isNotEmpty ||
      edits.any((step) => step.handle.trim().isEmpty)) {
    throw ArgumentError('Invalid media edits');
  }
  var height = s.height;
  if (s.kind == 'video') {
    if (height <= 0) throw ArgumentError('Invalid video height');
    final cap = switch (s.quality) {
      Quality.low => 480,
      Quality.medium => 720,
      Quality.full => 1080,
      Quality.original => height,
      _ => throw ArgumentError('Invalid video quality'),
    };
    if (height > cap) height = cap;
  } else if (s.kind == 'image') {
    if (!const {Quality.standard, Quality.hd, Quality.original}
        .contains(s.quality)) {
      throw ArgumentError('Invalid image quality');
    }
  } else if (s.quality != Quality.standard) {
    throw ArgumentError('Invalid media quality');
  }
  return Selection(s.handle, s.kind, s.quality, height, edits);
}

bool matchesEncoding(EncodingProof p, Selection frozen) {
  if (!identical(p.input, frozen) || !p.verified || !p.privateCapture) {
    return false;
  }
  if (frozen.kind == 'image' && frozen.edits.isNotEmpty && !p.editsApplied) {
    return false;
  }
  if (frozen.kind == 'video') {
    if (p.sourceHeight <= 0 || frozen.height <= 0) return false;
    final target = p.sourceHeight < frozen.height
        ? p.sourceHeight
        : frozen.height;
    if (p.renderedHeight != target) return false;
  }
  if (frozen.quality == Quality.original &&
      (!p.originalPreserved ||
          p.sourceHeight <= 0 ||
          p.renderedHeight != p.sourceHeight)) {
    return false;
  }
  final out = p.output;
  if (!_clean(out.object) ||
      !_clean(out.envelope) ||
      out.object == out.envelope ||
      out.object == frozen.handle ||
      out.envelope == frozen.handle ||
      out.bytes < 1 ||
      out.bytes > 2000000000 ||
      out.cipherBytes <= out.bytes ||
      out.cipherBytes > 9007199254740991 ||
      out.chunk <= 0) {
    return false;
  }
  final parts = (out.cipherBytes - 1) ~/ out.chunk + 1;
  return parts >= 1 && parts <= 10000;
}
