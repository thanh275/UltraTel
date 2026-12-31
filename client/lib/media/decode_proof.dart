import 'viewer.dart';

final class DecodeProof {
  final ViewAccess access;
  final Object token;
  final FileView view;
  final int outputBytes;
  final bool authenticated, complete, memoryOnly, readOnly, inertContent,
      networkBlocked;

  const DecodeProof({
    required this.access,
    required this.token,
    required this.view,
    required this.outputBytes,
    required this.authenticated,
    required this.complete,
    required this.memoryOnly,
    required this.readOnly,
    required this.inertContent,
    required this.networkBlocked,
  });
}

bool _safeName(String name) =>
    name.isNotEmpty &&
    name.length <= 255 &&
    name == name.trim() &&
    name != '.' &&
    name != '..' &&
    !name.endsWith('.') &&
    !RegExp(r'[\x00-\x1f\x7f-\x9f/\\:]').hasMatch(name);

bool _validChild(Child child) =>
    child.regular &&
    child.verified &&
    child.bytes > 0 &&
    child.bytes <= Viewer.maxOutput &&
    child.id.length <= 128 &&
    RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(child.id) &&
    _safeName(child.name);

FileView checkDecode(
  DecodeProof proof,
  ViewAccess access,
  Object token, {
  required int entries,
  required int limit,
  Child? expected,
}) {
  try {
    final view = proof.view;
    final bytes = proof.outputBytes;
    if (!identical(proof.access, access) ||
        !identical(proof.token, token) ||
        access.revoked ||
        !proof.authenticated ||
        !proof.complete ||
        !proof.memoryOnly ||
        !proof.readOnly ||
        !proof.inertContent ||
        !proof.networkBlocked ||
        bytes <= 0 ||
        bytes > 2000000000 ||
        view.handle.isEmpty ||
        !_safeName(view.name) ||
        entries < 0 ||
        limit < 0) {
      throw StateError('Invalid decode proof');
    }
    final format = Viewer.format(view.name);
    if (view.format != format && view.format != Format.metadata) {
      throw StateError('Invalid decode proof');
    }
    if (expected != null &&
        (!_validChild(expected) ||
            view.name != expected.name ||
            bytes != expected.bytes ||
            bytes > limit ||
            format == Format.metadata)) {
      throw StateError('Invalid decode proof');
    }
    final count = view.children.length;
    if (count < 0 ||
        count > entries ||
        count > Viewer.maxEntries ||
        (view.format != Format.archive && count != 0)) {
      throw StateError('Invalid decode proof');
    }
    final ids = <String>{};
    final names = <String>{};
    final children = <Child>[];
    for (var i = 0; i < count; i++) {
      final child = view.children[i];
      if (!_validChild(child) ||
          !ids.add(child.id) ||
          !names.add(child.name.toLowerCase())) {
        throw StateError('Invalid decode proof');
      }
      children.add(child);
    }
    if (view.children.length != count || access.revoked) {
      throw StateError('Invalid decode proof');
    }
    return FileView(
      view.handle,
      view.name,
      view.format,
      List<Child>.unmodifiable(children),
    );
  } catch (_) {
    throw StateError('Invalid decode proof');
  }
}
