import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

/// Computes WCAG 2.1 contrast ratio between two sRGB colors (`1.0`..`21.0`).
double _wcagContrastRatio(int r1, int g1, int b1, int r2, int g2, int b2) {
  final l1 = _relativeLuminance(r1, g1, b1);
  final l2 = _relativeLuminance(r2, g2, b2);
  final lighter = math.max(l1, l2);
  final darker = math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

double _relativeLuminance(int r, int g, int b) =>
    0.2126 * _linearizeChannel(r) +
    0.7152 * _linearizeChannel(g) +
    0.0722 * _linearizeChannel(b);

double _linearizeChannel(int channel) {
  final s = channel / 255.0;
  return s <= 0.04045
      ? s / 12.92
      : math.pow((s + 0.055) / 1.055, 2.4).toDouble();
}

/// Decodes two same-sized 8-bit non-interlaced PNG clips in pure Dart and
/// computes the 95th-percentile WCAG 1.4.11 contrast ratio of changed pixels.
({double contrastRatio, int changedPixels})? computePngFocusContrast(
  Uint8List beforePng,
  Uint8List afterPng,
) {
  final before = _decodePng(beforePng);
  final after = _decodePng(afterPng);
  if (before == null || after == null) return null;
  if (before.width != after.width || before.height != after.height) {
    return null;
  }

  final ratios = <double>[];
  final pixelCount = before.width * before.height;
  for (var i = 0; i < pixelCount; i++) {
    final (r1, g1, b1) = before.rgbAt(i);
    final (r2, g2, b2) = after.rgbAt(i);
    final delta = (r1 - r2).abs() + (g1 - g2).abs() + (b1 - b2).abs();
    if (delta >= 6) {
      ratios.add(_wcagContrastRatio(r1, g1, b1, r2, g2, b2));
    }
  }
  if (ratios.isEmpty) {
    return (contrastRatio: 1.0, changedPixels: 0);
  }
  ratios.sort();
  final idx = ((ratios.length - 1) * 0.95).floor();
  return (contrastRatio: ratios[idx], changedPixels: ratios.length);
}

// ---------------------------------------------------------------------------
// Minimal pure-Dart 8-bit PNG decoder (for CSP-independent WCAG 1.4.11 diff)
// ---------------------------------------------------------------------------

const List<int> _pngSignature = <int>[137, 80, 78, 71, 13, 10, 26, 10];

class _DecodedPng {
  const _DecodedPng({
    required this.width,
    required this.height,
    required this.bpp,
    required this.pixels,
  });

  final int width;
  final int height;
  final int bpp;
  final Uint8List pixels;

  (int, int, int) rgbAt(int pixelIndex) {
    final offset = pixelIndex * bpp;
    if (bpp == 1 || bpp == 2) {
      final gray = pixels[offset];
      return (gray, gray, gray);
    }
    return (pixels[offset], pixels[offset + 1], pixels[offset + 2]);
  }
}

class _PngHeader {
  const _PngHeader({
    required this.width,
    required this.height,
    required this.bpp,
  });

  final int width;
  final int height;
  final int bpp;
}

_DecodedPng? _decodePng(Uint8List bytes) {
  if (!_hasPngSignature(bytes)) return null;
  final parsed = _extractPngChunks(bytes);
  if (parsed == null) return null;
  final raw = _safeZlibDecode(parsed.idat);
  if (raw == null) return null;
  final pixels = _unfilterPngScanlines(
    raw,
    width: parsed.header.width,
    height: parsed.header.height,
    bpp: parsed.header.bpp,
  );
  if (pixels == null) return null;
  return _DecodedPng(
    width: parsed.header.width,
    height: parsed.header.height,
    bpp: parsed.header.bpp,
    pixels: pixels,
  );
}

({_PngHeader header, Uint8List idat})? _extractPngChunks(Uint8List bytes) {
  final data = ByteData.sublistView(bytes);
  final idat = BytesBuilder(copy: false);
  _PngHeader? header;

  var offset = 8;
  while (offset + 12 <= bytes.length) {
    final length = data.getUint32(offset);
    final dataStart = offset + 8;
    final dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) return null;

    final type = String.fromCharCodes(bytes.sublist(offset + 4, dataStart));
    if (type == 'IHDR') {
      header = _parsePngIhdr(bytes, dataStart, length);
      if (header == null) return null;
    } else if (type == 'IDAT') {
      idat.add(bytes.sublist(dataStart, dataEnd));
    } else if (type == 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }
  if (header == null) return null;
  return (header: header, idat: idat.takeBytes());
}

bool _hasPngSignature(Uint8List bytes) {
  if (bytes.length < 33) return false;
  for (var i = 0; i < _pngSignature.length; i++) {
    if (bytes[i] != _pngSignature[i]) return false;
  }
  return true;
}

_PngHeader? _parsePngIhdr(Uint8List bytes, int start, int length) {
  if (length < 13) return null;
  final data = ByteData.sublistView(bytes, start, start + 13);
  final width = data.getUint32(0);
  final height = data.getUint32(4);
  final bitDepth = bytes[start + 8];
  final colorType = bytes[start + 9];
  final interlace = bytes[start + 12];
  if (width == 0 || height == 0 || bitDepth != 8 || interlace != 0) {
    return null;
  }
  final bpp = switch (colorType) {
    0 => 1,
    2 => 3,
    4 => 2,
    6 => 4,
    _ => 0,
  };
  if (bpp == 0) return null;
  return _PngHeader(width: width, height: height, bpp: bpp);
}

List<int>? _safeZlibDecode(Uint8List compressed) {
  if (compressed.isEmpty) return null;
  try {
    return zlib.decode(compressed);
  } on Exception {
    return null;
  }
}

Uint8List? _unfilterPngScanlines(
  List<int> raw, {
  required int width,
  required int height,
  required int bpp,
}) {
  final stride = width * bpp;
  if (raw.length < height * (stride + 1)) return null;
  final pixels = Uint8List(height * stride);
  for (var y = 0; y < height; y++) {
    final srcRow = y * (stride + 1);
    final filter = raw[srcRow];
    if (filter > 4) return null;
    _unfilterPngRow(
      raw: raw,
      pixels: pixels,
      srcStart: srcRow + 1,
      dstStart: y * stride,
      stride: stride,
      bpp: bpp,
      filter: filter,
      hasPrevRow: y > 0,
    );
  }
  return pixels;
}

void _unfilterPngRow({
  required List<int> raw,
  required Uint8List pixels,
  required int srcStart,
  required int dstStart,
  required int stride,
  required int bpp,
  required int filter,
  required bool hasPrevRow,
}) {
  for (var x = 0; x < stride; x++) {
    final hasLeft = x >= bpp;
    final left = hasLeft ? pixels[dstStart + x - bpp] : 0;
    final up = hasPrevRow ? pixels[dstStart - stride + x] : 0;
    final upLeft = hasLeft && hasPrevRow
        ? pixels[dstStart - stride + x - bpp]
        : 0;
    pixels[dstStart + x] = _unfilterPngByte(
      filter,
      raw[srcStart + x],
      left,
      up,
      upLeft,
    );
  }
}

int _unfilterPngByte(int filter, int rawByte, int left, int up, int upLeft) =>
    switch (filter) {
      0 => rawByte,
      1 => (rawByte + left) & 0xFF,
      2 => (rawByte + up) & 0xFF,
      3 => (rawByte + ((left + up) >> 1)) & 0xFF,
      4 => (rawByte + _paethPredictor(left, up, upLeft)) & 0xFF,
      _ => rawByte,
    };

int _paethPredictor(int a, int b, int c) {
  final p = a + b - c;
  final pa = (p - a).abs();
  final pb = (p - b).abs();
  final pc = (p - c).abs();
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}
