import 'package:flutter/widgets.dart';

import '../features/pane.dart';
import '../chat/m4.dart';

Widget feature(
  String screen,
  bool vi,
  String room,
  M4Client? client,
  bool illustration,
  void Function(String, String) go,
  VoidCallback back,
) => FeaturePane(
  key: ValueKey((screen, room)),
  screen: screen,
  vi: vi,
  room: room,
  client: client,
  illustration: illustration,
  go: go,
  back: back,
);
