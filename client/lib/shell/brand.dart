import 'dart:ui' as ui;
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

const String brandIdentityCode = 'A-2-G2';

ThemeData bay(bool dark, {bool highContrast = false}) {
  final text = highContrast
      ? (dark ? Colors.white : Colors.black)
      : (dark ? const Color(0xfff1f6fb) : const Color(0xff13232f));
  final base = highContrast
      ? (dark ? Colors.black : Colors.white)
      : (dark ? const Color(0xff131c26) : Colors.white);
  final accent = highContrast
      ? (dark ? const Color(0xff80fff0) : const Color(0xff004650))
      : (dark ? const Color(0xff5de2d1) : const Color(0xff006c77));
  final tint = dark ? const Color(0xff103036) : const Color(0xffe2f6f2);
  final muted = highContrast
      ? (dark ? const Color(0xffdedede) : const Color(0xff303030))
      : (dark ? const Color(0xffadbdca) : const Color(0xff566673));
  final c =
      ColorScheme.fromSeed(
        seedColor: accent,
        brightness: dark ? Brightness.dark : Brightness.light,
        contrastLevel: highContrast ? 1.0 : 0.0,
      ).copyWith(
        primary: accent,
        onPrimary: dark ? base : Colors.white,
        secondaryContainer: tint,
        onSecondaryContainer: text,
        surface: base,
        onSurface: text,
        onSurfaceVariant: muted,
        error: dark ? const Color(0xffff99a7) : const Color(0xffb82a41),
      );
  return ThemeData(
    colorScheme: c,
    useMaterial3: true,
    scaffoldBackgroundColor: base,
    visualDensity: VisualDensity.standard,
    materialTapTargetSize: MaterialTapTargetSize.padded,
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: IconButton.styleFrom(minimumSize: const Size.square(48)),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: highContrast
          ? (dark ? const Color(0xff171717) : const Color(0xfff0f0f0))
          : Color.alphaBlend(muted.withValues(alpha: .08), base),
      enabledBorder: highContrast
          ? OutlineInputBorder(
              borderSide: BorderSide(color: muted, width: 2),
              borderRadius: BorderRadius.circular(19),
            )
          : null,
      border: OutlineInputBorder(
        borderSide: BorderSide.none,
        borderRadius: BorderRadius.circular(19),
      ),
      focusedBorder: OutlineInputBorder(
        borderSide: BorderSide(color: accent, width: highContrast ? 3.0 : 1.5),
        borderRadius: BorderRadius.circular(19),
      ),
    ),
  );
}

class Emblem extends StatelessWidget {
  final double size;
  const Emblem({super.key, this.size = 56});
  @override
  Widget build(BuildContext context) => Semantics(
    label: 'UltraTel',
    image: true,
    child: CustomPaint(size: Size.square(size), painter: _Mark()),
  );
}

class _Mark extends CustomPainter {
  @override
  void paint(Canvas c, Size size) {
    c.scale(size.width / 100);
    const r = Rect.fromLTWH(0, 0, 100, 100);
    c.drawRRect(
      RRect.fromRectAndRadius(r, const Radius.circular(24)),
      Paint()
        ..shader = ui.Gradient.linear(Offset.zero, const Offset(86, 100), [
          const Color(0xff02baa6),
          const Color(0xff0755a5),
        ]),
    );
    c.drawPath(
      Path()
        ..moveTo(27, 26)
        ..lineTo(27, 49)
        ..cubicTo(27, 60, 31, 66, 40, 70)
        ..lineTo(38, 82)
        ..lineTo(57, 71)
        ..cubicTo(68, 68, 73, 60, 73, 49)
        ..lineTo(73, 26),
      Paint()
        ..color = Colors.white
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..strokeWidth = 11
        ..style = PaintingStyle.stroke,
    );
    c.drawCircle(const Offset(50, 43), 6, Paint()..color = Colors.white);
  }

  @override
  bool shouldRepaint(_Mark oldDelegate) => false;
}

class Frost extends StatelessWidget {
  final Widget child;
  final double radius;
  const Frost({super.key, required this.child, this.radius = 32});
  @override
  Widget build(BuildContext context) {
    final c = Theme.of(context).colorScheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final hi = highContrast || MediaQuery.disableAnimationsOf(context);
    final rad = BorderRadius.circular(radius);
    final inner = Material(
      color: c.surface.withValues(alpha: hi ? 1 : .91),
      shape: RoundedRectangleBorder(
        borderRadius: rad,
        side: highContrast
            ? BorderSide(color: c.onSurface, width: 2)
            : BorderSide(color: c.outlineVariant.withValues(alpha: .52)),
      ),
      child: child,
    );
    return DecoratedBox(
      decoration: BoxDecoration(
        borderRadius: rad,
        boxShadow: [
          BoxShadow(
            color: c.shadow.withValues(alpha: .08),
            blurRadius: 24,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: rad,
        child: hi
            ? inner
            : BackdropFilter(
                filter: ui.ImageFilter.blur(sigmaX: 12, sigmaY: 12),
                child: inner,
              ),
      ),
    );
  }
}

class Dock extends StatelessWidget {
  final List<String> names;
  final int index, badge;
  final ValueChanged<int> choose;
  final bool rail;
  const Dock(
    this.names,
    this.index,
    this.badge,
    this.choose, {
    super.key,
    this.rail = false,
  });
  @override
  Widget build(BuildContext context) {
    final c = Theme.of(context).colorScheme;
    final reduced = MediaQuery.disableAnimationsOf(context);
    const icons = [
      Icons.people_outline_rounded,
      Icons.call_outlined,
      Icons.forum_outlined,
      Icons.settings_outlined,
    ];
    return Frost(
      radius: 35,
      child: Padding(
        padding: const EdgeInsets.all(5),
        child: LayoutBuilder(
          builder: (context, box) {
            final unit = (rail ? box.maxHeight : box.maxWidth) / 4;
            return Stack(
              children: [
                TweenAnimationBuilder<double>(
                  tween: Tween(end: index.toDouble()),
                  duration: Duration(milliseconds: reduced ? 0 : 320),
                  curve: Curves.easeOutCubic,
                  builder: (context, value, child) {
                    final factor = math.sin(
                      (value - index).abs().clamp(0, 1) * math.pi,
                    );
                    return Positioned(
                      left: rail ? 0 : value * unit,
                      top: rail ? value * unit : 0,
                      width: rail ? box.maxWidth : unit,
                      height: rail ? unit : box.maxHeight,
                      child: IgnorePointer(
                        child: Transform.scale(
                          scaleX: 1 + factor * (rail ? -.05 : .09),
                          scaleY: 1 + factor * (rail ? .09 : -.05),
                          child: child,
                        ),
                      ),
                    );
                  },
                  child: DecoratedBox(
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(28),
                      color: c.secondaryContainer,
                      border: Border.all(
                        color: c.primary.withValues(alpha: .18),
                      ),
                    ),
                  ),
                ),
                Flex(
                  direction: rail ? Axis.vertical : Axis.horizontal,
                  children: [
                    for (int i = 0; i < 4; i++)
                      Expanded(
                        child: Semantics(
                          selected: i == index,
                          button: true,
                          label: names[i],
                          child: Tooltip(
                            message: names[i],
                            child: InkWell(
                              customBorder: const StadiumBorder(),
                              onTap: () => choose(i),
                              child: Center(
                                child: Column(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Badge(
                                      isLabelVisible: i == 2 && badge > 0,
                                      label: Text(
                                        badge > 99 ? '99+' : '$badge',
                                      ),
                                      child: Icon(
                                        icons[i],
                                        color: i == index
                                            ? c.primary
                                            : c.onSurfaceVariant,
                                      ),
                                    ),
                                    if (!rail &&
                                        unit >= 68 &&
                                        MediaQuery.textScalerOf(context)
                                                .scale(11) <
                                            15)
                                      Text(
                                        names[i],
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(
                                          fontSize: 11,
                                          fontWeight: FontWeight.w600,
                                          color: i == index
                                              ? c.primary
                                              : c.onSurfaceVariant,
                                        ),
                                      ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}
