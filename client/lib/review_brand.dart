import 'package:material_ui/material_ui.dart';

import 'capture.dart' as capture;
import 'shell/brand.dart';

// INTERNAL_REVIEW=true. REVIEW_CHAT=true opens the offline chat illustration.
const _english = String.fromEnvironment('LANGUAGE', defaultValue: 'vi') == 'en';

String _label(String vi, String en) => _english ? en : vi;

void main() {
  if (!const bool.fromEnvironment('INTERNAL_REVIEW')) {
    throw StateError('INTERNAL_REVIEW is required');
  }
  if (const bool.fromEnvironment('REVIEW_CHAT')) {
    capture.main();
    return;
  }
  runApp(
    MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: bay(false),
      home: Scaffold(
        body: SafeArea(
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 640),
              child: ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  Text(
                    '${_label('Nhận diện', 'Brand identity')} · ${brandIdentityCode.replaceAll('-', '–')}',
                    style: const TextStyle(fontSize: 24, fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 6),
                  Text(_label(
                    'Lời nhắn · Vịnh ngọc · Kính nổi',
                    'Message · Jade Bay · Floating Glass',
                  )),
                  Text(_label(
                    'Chỉ nhận diện được phê duyệt ngày 27/12/2026 (M0-r2). Bản xem trước chỉ để minh họa, không phải bằng chứng phát hành.',
                    'Only the brand identity was approved on 27/12/2026 (M0-r2). Illustrative preview only, never release evidence.',
                  )),
                  for (final highContrast in [false, true])
                    for (final dark in [false, true])
                      _panel(dark, highContrast),
                ],
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

Widget _panel(bool dark, bool highContrast) {
  final theme = bay(dark, highContrast: highContrast);
  final c = theme.colorScheme;
  final mode = dark ? _label('Tối', 'Dark') : _label('Sáng', 'Light');
  final contrast = highContrast
      ? _label('Tương phản cao', 'High contrast')
      : _label('Tiêu chuẩn', 'Standard');
  return Padding(
    padding: const EdgeInsets.only(top: 16),
    child: Theme(
      data: theme,
      child: Material(
        color: c.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: BorderSide(color: c.outlineVariant),
        ),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                '$mode · $contrast',
                style: theme.textTheme.titleLarge?.copyWith(color: c.onSurface),
              ),
              const SizedBox(height: 16),
              Wrap(
                spacing: 24,
                runSpacing: 12,
                crossAxisAlignment: WrapCrossAlignment.end,
                children: [
                  for (final size in const <double>[20, 32, 64])
                    Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Emblem(size: size),
                        const SizedBox(height: 6),
                        Text('${size.toInt()}', style: TextStyle(color: c.onSurface)),
                      ],
                    ),
                ],
              ),
              const SizedBox(height: 20),
              Text(
                _label(
                  'Tỷ lệ tương phản · Chỉ áp dụng cho màu đơn sắc',
                  'Contrast ratios · Solid colors only',
                ),
                style: theme.textTheme.titleSmall?.copyWith(color: c.onSurface),
              ),
              const SizedBox(height: 8),
              _sample(
                _label('Chữ chính / nền', 'On surface / surface'),
                c.onSurface,
                c.surface,
              ),
              _sample(
                _label('Chữ phụ / nền', 'On surface variant / surface'),
                c.onSurfaceVariant,
                c.surface,
              ),
              _sample(
                _label('Màu chính / nền', 'Primary / surface'),
                c.primary,
                c.surface,
              ),
              _sample(
                _label('Chữ trên màu chính / màu chính', 'On primary / primary'),
                c.onPrimary,
                c.primary,
              ),
              _sample(
                _label(
                  'Chữ trên nền phụ / nền phụ',
                  'On secondary container / secondary container',
                ),
                c.onSecondaryContainer,
                c.secondaryContainer,
              ),
            ],
          ),
        ),
      ),
    ),
  );
}

Widget _sample(String label, Color foreground, Color background) {
  final a = foreground.computeLuminance();
  final b = background.computeLuminance();
  final lighter = a > b ? a : b;
  final darker = a > b ? b : a;
  final ratio = (lighter + .05) / (darker + .05);
  return ColoredBox(
    color: background,
    child: Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Wrap(
        alignment: WrapAlignment.spaceBetween,
        spacing: 12,
        runSpacing: 4,
        children: [
          Text(label, style: TextStyle(color: foreground)),
          Text(
            '${ratio.toStringAsFixed(2)}:1',
            style: TextStyle(color: foreground, fontWeight: FontWeight.bold),
          ),
        ],
      ),
    ),
  );
}
