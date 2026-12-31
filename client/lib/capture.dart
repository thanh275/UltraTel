// Internal capture build. Never linked from production main. No remote ports or real account.
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/widgets.dart';

import 'shell/app.dart';
import 'shell/entry.dart';
import 'shell/illustrations.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final plates = Plates();
  if (const bool.fromEnvironment('INTERNAL_REVIEW')) {
    FlutterError.onError = (error) {
      debugPrintSynchronously('REVIEW_ERROR:${error.exceptionAsString()}');
      FlutterError.presentError(error);
    };
    WidgetsBinding.instance.addPostFrameCallback((_) {
      WidgetsBinding.instance.addPersistentFrameCallback((_) {
        _layout(plates.screen);
      });
    });
  }
  runApp(
    AbsorbPointer(
      child: UltraTel(feature: feature, plates: plates),
    ),
  );
}

// Only the offline, internal illustration reports geometry. No text is exported.
String? _previous;
void _layout(String scene) {
  var count = 0, flex = 0, clipped = 0;
  final failures = <String>[];
  // Account-free artwork only: log category and policy, never the text.
  final overflow = <String>[];
  final sample = Plates();
  final rows = sample.chats(sample.language == 'vi');
  void visit(RenderObject o) {
    if (o is RenderOffstage && o.offstage) return;
    if (o is RenderBox && !o.hasSize) return;
    if (o is RenderParagraph) {
      count++;
      if (o.didExceedMaxLines) {
        clipped++;
        final text = o.text.toPlainText();
        final role = rows.any((r) => r.subtitle == text)
            ? 'preview'
            : rows.any((r) => r.title == text)
            ? 'title'
            : 'other';
        overflow.add('$role:${o.maxLines}:${o.overflow.name}');
      }
    }
    if (o is RenderFlex) {
      flex++;
      final horizontal = o.direction == Axis.horizontal;
      double axis(Size s) => horizontal ? s.width : s.height;
      var used = 0.0;
      var children = 0;
      o.visitChildren((child) {
        if (child is RenderBox && child.hasSize) {
          used += axis(child.size);
          children++;
        }
      });
      if (children > 1) used += (children - 1) * o.spacing;
      if (used > axis(o.size) + 0.5) {
        failures.add(
          '${horizontal ? 'x' : 'y'}:${used.round()}/${axis(o.size).round()}',
        );
      }
    }
    o.visitChildren(visit);
  }

  for (final view in RendererBinding.instance.renderViews) {
    visit(view);
  }
  final sz =
      WidgetsBinding.instance.platformDispatcher.views.first.physicalSize;
  final result = jsonEncode([
    scene,
    sz.width,
    sz.height,
    count,
    flex,
    clipped,
    failures,
    overflow,
  ]);
  if (result != _previous) {
    debugPrintSynchronously('REVIEW_FRAME:$result');
    _previous = result;
  }
}
