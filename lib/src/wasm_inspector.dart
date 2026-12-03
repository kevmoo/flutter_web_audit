import 'dart:convert';
import 'dart:typed_data';

/// Aggregated string and embedded-data bloat metrics extracted from a Wasm
/// binary's `Import` and `Data` sections.
class WasmStringBloatSummary {
  const WasmStringBloatSummary({
    this.importedStringCount = 0,
    this.importedStringBytes = 0,
    this.platformTableCount = 0,
    this.platformTableBytes = 0,
    this.base64BlobCount = 0,
    this.base64BlobBytes = 0,
    this.embeddedTtfCount = 0,
    this.svgPathCount = 0,
    this.svgPathBytes = 0,
    this.grammarClusterCount = 0,
    this.topSamples = const <String>[],
  });

  final int importedStringCount;
  final int importedStringBytes;
  final int platformTableCount;
  final int platformTableBytes;
  final int base64BlobCount;
  final int base64BlobBytes;
  final int embeddedTtfCount;
  final int svgPathCount;
  final int svgPathBytes;
  final int grammarClusterCount;
  final List<String> topSamples;

  /// Imported string constant bytes excluding recognized Flutter Web engine
  /// Unicode and font-fallback lookup tables.
  int get appImportedStringBytes => importedStringBytes > platformTableBytes
      ? importedStringBytes - platformTableBytes
      : 0;

  Map<String, Object?> toJson() => <String, Object?>{
    'imported_string_count': importedStringCount,
    'imported_string_bytes': importedStringBytes,
    if (platformTableCount > 0) 'platform_table_count': platformTableCount,
    if (platformTableBytes > 0) 'platform_table_bytes': platformTableBytes,
    'app_imported_string_bytes': appImportedStringBytes,
    'base64_blob_count': base64BlobCount,
    'base64_blob_bytes': base64BlobBytes,
    'embedded_ttf_count': embeddedTtfCount,
    'svg_path_count': svgPathCount,
    'svg_path_bytes': svgPathBytes,
    'grammar_cluster_count': grammarClusterCount,
    'top_samples': topSamples,
  };
}

/// Static structural inspection result for a WebAssembly binary.
class WasmInspectionResult {
  const WasmInspectionResult({
    required this.valid,
    required this.totalBytes,
    this.error,
    this.sectionBytes = const <String, int>{},
    this.usesJsStringBuiltins = false,
    this.usesJsTagExceptionHandling = false,
    this.unstrippedNameSectionBytes = 0,
    this.sourceMappingUrl,
    this.stringBloat = const WasmStringBloatSummary(),
  });

  final bool valid;
  final int totalBytes;
  final String? error;
  final Map<String, int> sectionBytes;
  final bool usesJsStringBuiltins;
  final bool usesJsTagExceptionHandling;
  final int unstrippedNameSectionBytes;
  final String? sourceMappingUrl;
  final WasmStringBloatSummary stringBloat;

  Map<String, Object?> toJson() => <String, Object?>{
    'valid': valid,
    'total_bytes': totalBytes,
    if (error != null) 'error': error,
    'section_bytes': sectionBytes,
    'uses_js_string_builtins': usesJsStringBuiltins,
    'uses_js_tag_exception_handling': usesJsTagExceptionHandling,
    'unstripped_name_section_bytes': unstrippedNameSectionBytes,
    if (sourceMappingUrl != null) 'source_mapping_url': sourceMappingUrl,
    'string_bloat': stringBloat.toJson(),
  };
}

/// Pure-Dart static inspector for WebAssembly (including WasmGC) binaries.
///
/// Parses the module header, section framing, `Import` section (with full
/// WasmGC type framing), `Data` segments, and `Custom` sections (`name`,
/// `sourceMappingURL`) without disassembling the `Code` section.
// ignore: avoid_classes_with_only_static_members
class WasmInspector {
  static WasmInspectionResult inspect(Uint8List bytes) {
    try {
      return _WasmParser(bytes).parse();
    } on _WasmParseError catch (e) {
      return WasmInspectionResult(
        valid: false,
        totalBytes: bytes.length,
        error: e.message,
      );
    }
  }
}

class _WasmParseError implements Exception {
  const _WasmParseError(this.message);

  final String message;
}

const Map<int, String> _standardSectionNames = <int, String>{
  1: 'Type',
  2: 'Import',
  3: 'Function',
  4: 'Table',
  5: 'Memory',
  6: 'Global',
  7: 'Export',
  8: 'Start',
  9: 'Element',
  10: 'Code',
  11: 'Data',
  12: 'DataCount',
  13: 'Tag',
};

const int _minBase64Length = 4096;
const int _minPlatformTableLength = 16 * 1024;
const int _minDataSliceLength = 12;
const int _minSvgPathLength = 12;
const int _minGrammarLength = 40;
const int _maxTopSamples = 5;
const int _maxSamplePreviewChars = 64;
const int _maxNamedCustomSections = 8;

final RegExp _safeCustomNamePattern = RegExp(r'^[A-Za-z0-9._:-]{1,32}$');
final RegExp _svgStartPattern = RegExp(
  r'^[Mm]\s*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[\s,]+[+-]?|[+-])(?:\d+(?:\.\d*)?|\.\d+)',
);
final RegExp _svgAttrPattern = RegExp(r'''\bd\s*=\s*["']([^"']{12,})["']''');
final RegExp _wordTokenPattern = RegExp(r'[A-Za-z_][A-Za-z0-9_]*');
final RegExp _localeCodePattern = RegExp(r'\b[a-z]{2,3}[_-][A-Z]{2}\b');
final RegExp _timezonePattern = RegExp(
  r'\b(?:America|Europe|Asia|Africa|Pacific|Australia)/[A-Za-z0-9_+-]+',
);

const Set<String> _programmingKeywords = <String>{
  'abstract',
  'as',
  'assert',
  'async',
  'await',
  'break',
  'case',
  'catch',
  'class',
  'const',
  'continue',
  'default',
  'delete',
  'do',
  'else',
  'enum',
  'export',
  'extends',
  'false',
  'final',
  'finally',
  'for',
  'function',
  'goto',
  'if',
  'implements',
  'import',
  'in',
  'interface',
  'let',
  'mixin',
  'namespace',
  'new',
  'null',
  'package',
  'private',
  'protected',
  'public',
  'return',
  'sizeof',
  'static',
  'struct',
  'super',
  'switch',
  'template',
  'this',
  'throw',
  'true',
  'try',
  'typedef',
  'typeof',
  'union',
  'var',
  'virtual',
  'void',
  'volatile',
  'while',
  'yield',
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
  'CREATE',
  'ALTER',
  'WHERE',
  'GROUP',
  'HAVING',
  'ORDER',
};

const List<String> _grammarScopeMarkers = <String>[
  'keyword.',
  'storage.',
  'entity.name.',
  'constant.numeric',
  'constant.language',
  'string.quoted',
  'comment.line',
  'comment.block',
  'support.function',
  'punctuation.definition',
  'variable.parameter',
  'meta.function',
  'hljs-',
];

const List<String> _grammarStructureMarkers = <String>[
  'begin:',
  'end:',
  'contains:',
  'keywords:',
  'className:',
  'patterns:',
  'scopeName',
];

const List<String> _cldrSkeletonMarkers = <String>[
  'yMMMMEEEEd',
  'yMMMMd',
  'yMMMd',
  'yMd',
  'MMMMEEEEd',
  'yQQQQ',
  'Hms',
  'MEd',
];

class _WasmReader {
  _WasmReader(this._bytes, this._offset, this._end);

  final Uint8List _bytes;
  int _offset;
  final int _end;

  int get remaining => _end - _offset;
  bool get isAtEnd => _offset >= _end;

  int readByte() {
    if (_offset >= _end) {
      throw const _WasmParseError('Unexpected end of Wasm binary');
    }
    return _bytes[_offset++];
  }

  int readU32() {
    var result = 0;
    var shift = 0;
    while (true) {
      final byte = readByte();
      if (shift == 28 && byte >= 0x10) {
        throw const _WasmParseError('Invalid u32 LEB128 encoding');
      }
      result |= (byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) {
        return result;
      }
      shift += 7;
    }
  }

  void skipU64() {
    var shift = 0;
    while (true) {
      final byte = readByte();
      if (shift == 63 && byte > 0x01) {
        throw const _WasmParseError('Invalid u64 LEB128 encoding');
      }
      if ((byte & 0x80) == 0) {
        return;
      }
      shift += 7;
    }
  }

  void skipS32() {
    _skipSignedLeb128(maxShift: 28, validFinalMask: 0x78);
  }

  void skipS33() {
    _skipSignedLeb128(maxShift: 28, validFinalMask: 0x70);
  }

  void skipS64() {
    _skipSignedLeb128(maxShift: 63, validFinalMask: 0x7F);
  }

  void _skipSignedLeb128({required int maxShift, required int validFinalMask}) {
    var shift = 0;
    while (true) {
      final byte = readByte();
      if (shift == maxShift) {
        final masked = byte & validFinalMask;
        if ((byte & 0x80) != 0 || (masked != 0 && masked != validFinalMask)) {
          throw const _WasmParseError('Invalid signed LEB128 encoding');
        }
        return;
      }
      if ((byte & 0x80) == 0) {
        return;
      }
      shift += 7;
    }
  }

  Uint8List readBytes(int length) {
    if (length < 0 || length > remaining) {
      throw _WasmParseError(
        'Truncated Wasm payload: needed $length bytes, '
        'only $remaining remaining',
      );
    }
    final slice = Uint8List.sublistView(_bytes, _offset, _offset + length);
    _offset += length;
    return slice;
  }

  Uint8List readNameBytes() => readBytes(readU32());

  String readUtf8Name() => utf8.decode(readNameBytes(), allowMalformed: true);

  _WasmReader subReader(int length) {
    if (length < 0 || length > remaining) {
      throw _WasmParseError(
        'Section length $length exceeds remaining $remaining bytes',
      );
    }
    final start = _offset;
    _offset += length;
    return _WasmReader(_bytes, start, _offset);
  }
}

class _WasmParser {
  _WasmParser(this._bytes);

  final Uint8List _bytes;
  final Map<String, int> _sectionBytes = <String, int>{};
  final _BloatTracker _bloat = _BloatTracker();
  int _otherCustomNameCount = 0;
  bool _usesJsStringBuiltins = false;
  bool _usesJsTagExceptionHandling = false;
  int _unstrippedNameSectionBytes = 0;
  String? _sourceMappingUrl;

  WasmInspectionResult parse() {
    _validateHeader(_bytes);
    final reader = _WasmReader(_bytes, 8, _bytes.length);
    while (!reader.isAtEnd) {
      final sectionId = reader.readByte();
      final sectionSize = reader.readU32();
      final sectionReader = reader.subReader(sectionSize);
      _parseSection(sectionId, sectionReader, sectionSize);
    }
    return WasmInspectionResult(
      valid: true,
      totalBytes: _bytes.length,
      sectionBytes: Map<String, int>.unmodifiable(_sectionBytes),
      usesJsStringBuiltins: _usesJsStringBuiltins,
      usesJsTagExceptionHandling: _usesJsTagExceptionHandling,
      unstrippedNameSectionBytes: _unstrippedNameSectionBytes,
      sourceMappingUrl: _sourceMappingUrl,
      stringBloat: _bloat.build(),
    );
  }

  void _parseSection(int sectionId, _WasmReader reader, int sectionSize) {
    if (sectionId == 0) {
      _parseCustomSection(reader, sectionSize);
      return;
    }
    final sectionName = _standardSectionNames[sectionId];
    if (sectionName == null) {
      throw _WasmParseError('Unknown Wasm section ID: $sectionId');
    }
    _addSectionBytes(sectionName, sectionSize);
    if (sectionId == 2) {
      _parseImportSection(reader);
    } else if (sectionId == 11) {
      _parseDataSection(reader);
    }
  }

  void _addSectionBytes(String key, int size) {
    _sectionBytes[key] = (_sectionBytes[key] ?? 0) + size;
  }

  void _parseCustomSection(_WasmReader reader, int sectionSize) {
    final name = reader.readUtf8Name();
    if (name == 'name') {
      _addSectionBytes('Custom(name)', sectionSize);
      if (!_isStrippedModuleNameStub(reader)) {
        _unstrippedNameSectionBytes += sectionSize;
      }
      return;
    }
    if (name == 'sourceMappingURL') {
      _addSectionBytes('Custom(sourceMappingURL)', sectionSize);
      final url = reader.readUtf8Name();
      if (url.isNotEmpty) {
        _sourceMappingUrl = url;
      }
      return;
    }
    _addSectionBytes(_otherCustomSectionKey(name), sectionSize);
  }

  static bool _isStrippedModuleNameStub(_WasmReader reader) {
    if (reader.isAtEnd) return true;
    try {
      final subsectionId = reader.readByte();
      if (subsectionId != 0x00) return false;
      final subSize = reader.readU32();
      return subSize < 256 && subSize == reader.remaining;
    } on _WasmParseError {
      return false;
    }
  }

  String _otherCustomSectionKey(String name) {
    if (!_safeCustomNamePattern.hasMatch(name)) {
      return 'Custom(other)';
    }
    final key = 'Custom($name)';
    if (_sectionBytes.containsKey(key)) {
      return key;
    }
    if (_otherCustomNameCount >= _maxNamedCustomSections) {
      return 'Custom(other)';
    }
    _otherCustomNameCount++;
    return key;
  }

  void _parseImportSection(_WasmReader reader) {
    final count = reader.readU32();
    if (count > reader.remaining) {
      throw _WasmParseError(
        'Import count $count exceeds remaining section bytes',
      );
    }
    for (var i = 0; i < count; i++) {
      final moduleName = reader.readUtf8Name();
      final fieldBytes = reader.readNameBytes();
      final kind = reader.readByte();
      _skipImportDesc(reader, kind);
      _recordImport(moduleName, fieldBytes, kind);
    }
    if (!reader.isAtEnd) {
      throw const _WasmParseError('Trailing bytes in Import section');
    }
  }

  void _recordImport(String moduleName, Uint8List fieldBytes, int kind) {
    if (kind == 0x04) {
      _usesJsTagExceptionHandling = true;
    }
    if (moduleName == 'wasm:js-string') {
      _usesJsStringBuiltins = true;
    } else if (moduleName.isEmpty) {
      final text = utf8.decode(fieldBytes, allowMalformed: true);
      _bloat.recordImportedString(text, fieldBytes.length);
    }
  }

  void _skipImportDesc(_WasmReader reader, int kind) {
    switch (kind) {
      case 0x00:
        reader.readU32();
      case 0x01:
        _skipRefType(reader);
        _skipLimits(reader);
      case 0x02:
        _skipLimits(reader);
      case 0x03:
        _skipValType(reader);
        final mut = reader.readByte();
        if (mut > 0x01) {
          throw _WasmParseError('Invalid global mutability: $mut');
        }
      case 0x04:
        final attr = reader.readByte();
        if (attr != 0x00) {
          throw _WasmParseError('Invalid tag attribute: $attr');
        }
        reader.readU32();
      default:
        throw _WasmParseError(
          'Unknown import kind: 0x${kind.toRadixString(16)}',
        );
    }
  }

  void _parseDataSection(_WasmReader reader) {
    final count = reader.readU32();
    if (count > reader.remaining) {
      throw _WasmParseError(
        'Data segment count $count exceeds remaining section bytes',
      );
    }
    for (var i = 0; i < count; i++) {
      final segment = _readDataSegment(reader);
      _scanDataSegmentBytes(segment);
    }
    if (!reader.isAtEnd) {
      throw const _WasmParseError('Trailing bytes in Data section');
    }
  }

  Uint8List _readDataSegment(_WasmReader reader) {
    final flags = reader.readU32();
    switch (flags) {
      case 0x00:
        _skipDataOffsetExpr(reader);
      case 0x01:
        break;
      case 0x02:
        reader.readU32();
        _skipDataOffsetExpr(reader);
      default:
        throw _WasmParseError('Invalid data segment flags: $flags');
    }
    return reader.readBytes(reader.readU32());
  }

  void _scanDataSegmentBytes(Uint8List segment) {
    var sliceStart = -1;
    for (var i = 0; i <= segment.length; i++) {
      final printable = i < segment.length && _isPrintableAscii(segment[i]);
      if (printable) {
        if (sliceStart < 0) sliceStart = i;
      } else if (sliceStart >= 0) {
        final length = i - sliceStart;
        if (length >= _minDataSliceLength) {
          final text = String.fromCharCodes(segment, sliceStart, i);
          _bloat.inspectString(text);
        }
        sliceStart = -1;
      }
    }
  }
}

void _validateHeader(Uint8List bytes) {
  if (bytes.length < 8) {
    throw _WasmParseError(
      'Truncated Wasm header: expected at least 8 bytes, got ${bytes.length}',
    );
  }
  if (bytes[0] != 0x00 ||
      bytes[1] != 0x61 ||
      bytes[2] != 0x73 ||
      bytes[3] != 0x6D) {
    throw const _WasmParseError('Invalid Wasm magic bytes');
  }
  final version =
      bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
  if (version != 1) {
    throw _WasmParseError('Unsupported Wasm version: $version');
  }
}

void _skipRefType(_WasmReader reader) {
  final code = reader.readByte();
  if (code == 0x63 || code == 0x64) {
    reader.skipS33();
    return;
  }
  if (code >= 0x69 && code <= 0x74) {
    return;
  }
  throw _WasmParseError('Invalid reftype: 0x${code.toRadixString(16)}');
}

void _skipValType(_WasmReader reader) {
  final code = reader.readByte();
  if (code >= 0x7B && code <= 0x7F) {
    return;
  }
  if (code == 0x63 || code == 0x64) {
    reader.skipS33();
    return;
  }
  if (code >= 0x69 && code <= 0x74) {
    return;
  }
  throw _WasmParseError('Invalid valtype: 0x${code.toRadixString(16)}');
}

void _skipLimits(_WasmReader reader) {
  final flags = reader.readByte();
  if ((flags & ~0x07) != 0) {
    throw _WasmParseError('Invalid limits flags: 0x${flags.toRadixString(16)}');
  }
  final hasMax = (flags & 0x01) != 0;
  final is64 = (flags & 0x04) != 0;
  if (is64) {
    reader.skipU64();
    if (hasMax) reader.skipU64();
  } else {
    reader.readU32();
    if (hasMax) reader.readU32();
  }
}

void _skipDataOffsetExpr(_WasmReader reader) {
  while (!reader.isAtEnd) {
    final op = reader.readByte();
    switch (op) {
      case 0x0B:
        return;
      case 0x41:
        reader.skipS32();
      case 0x42:
        reader.skipS64();
      case 0x23:
        reader.readU32();
      case 0x6A:
      case 0x6B:
      case 0x6C:
      case 0x7C:
      case 0x7D:
      case 0x7E:
        break;
      default:
        throw _WasmParseError(
          'Unsupported opcode in data offset expression: '
          '0x${op.toRadixString(16)}',
        );
    }
  }
  throw const _WasmParseError('Unterminated data offset expression');
}

bool _isPrintableAscii(int byte) =>
    (byte >= 0x20 && byte <= 0x7E) ||
    byte == 0x09 ||
    byte == 0x0A ||
    byte == 0x0D;

class _BloatSample {
  const _BloatSample(this.bytes, this.label);

  final int bytes;
  final String label;
}

class _BloatTracker {
  int _importedStringCount = 0;
  int _importedStringBytes = 0;
  int _platformTableCount = 0;
  int _platformTableBytes = 0;
  int _base64BlobCount = 0;
  int _base64BlobBytes = 0;
  int _embeddedTtfCount = 0;
  int _svgPathCount = 0;
  int _svgPathBytes = 0;
  int _grammarClusterCount = 0;
  final List<_BloatSample> _topSamples = <_BloatSample>[];

  void recordImportedString(String text, int rawBytes) {
    _importedStringCount++;
    _importedStringBytes += rawBytes;
    if (_isFlutterWebPlatformTable(text)) {
      _platformTableCount++;
      _platformTableBytes += rawBytes;
      return;
    }
    inspectString(text);
  }

  void inspectString(String text) {
    final base64Bytes = _scanBase64Blobs(text);
    if (base64Bytes > 0 && base64Bytes * 10 >= text.length * 9) {
      return;
    }
    if (_scanSvgPaths(text)) {
      return;
    }
    if (_isGrammarOrLocaleCluster(text)) {
      _grammarClusterCount++;
      _recordSample('grammar', text.length, text);
    }
  }

  int _scanBase64Blobs(String text) {
    if (text.length < _minBase64Length) return 0;
    var matchedBytes = 0;
    var index = 0;
    while (index < text.length) {
      if (!_isBase64BodyChar(text.codeUnitAt(index))) {
        index++;
        continue;
      }
      final runEnd = _scanBase64RunEnd(text, index);
      final runLength = runEnd - index;
      if (runLength >= _minBase64Length &&
          _isLikelyBase64Blob(text, index, runEnd)) {
        matchedBytes += runLength;
        _recordBase64Blob(text.substring(index, runEnd));
      }
      index = runEnd;
    }
    return matchedBytes;
  }

  void _recordBase64Blob(String blob) {
    _base64BlobCount++;
    _base64BlobBytes += blob.length;
    final isFont = blob.startsWith('AAEAAA') || blob.startsWith('T1RUT');
    if (isFont) {
      _embeddedTtfCount++;
    }
    _recordSample(isFont ? 'base64/ttf' : 'base64', blob.length, blob);
  }

  bool _scanSvgPaths(String text) {
    final trimmed = text.trim();
    if (_isSvgPathString(trimmed)) {
      _svgPathCount++;
      _svgPathBytes += trimmed.length;
      _recordSample('svg', trimmed.length, trimmed);
      return true;
    }
    if (!text.contains('d=')) return false;
    for (final match in _svgAttrPattern.allMatches(text)) {
      final candidate = match.group(1)!.trim();
      if (_isSvgPathString(candidate)) {
        _svgPathCount++;
        _svgPathBytes += candidate.length;
        _recordSample('svg', candidate.length, candidate);
      }
    }
    return false;
  }

  void _recordSample(String kind, int bytes, String text) {
    final label = '[$kind ${bytes}B] ${_formatSamplePreview(text)}';
    _topSamples
      ..add(_BloatSample(bytes, label))
      ..sort(_compareSamples);
    if (_topSamples.length > _maxTopSamples) {
      _topSamples.removeRange(_maxTopSamples, _topSamples.length);
    }
  }

  WasmStringBloatSummary build() => WasmStringBloatSummary(
    importedStringCount: _importedStringCount,
    importedStringBytes: _importedStringBytes,
    platformTableCount: _platformTableCount,
    platformTableBytes: _platformTableBytes,
    base64BlobCount: _base64BlobCount,
    base64BlobBytes: _base64BlobBytes,
    embeddedTtfCount: _embeddedTtfCount,
    svgPathCount: _svgPathCount,
    svgPathBytes: _svgPathBytes,
    grammarClusterCount: _grammarClusterCount,
    topSamples: List<String>.unmodifiable(
      _topSamples.map((_BloatSample s) => s.label),
    ),
  );
}

bool _isFlutterWebPlatformTable(String text) {
  if (text.length < _minPlatformTableLength) return false;
  return _isBase36CsvLookupTable(text) || _isRleUnicodePropertyTable(text);
}

bool _isBase36CsvLookupTable(String text) {
  var commas = 0;
  var digits = 0;
  for (var i = 0; i < text.length; i++) {
    final cu = text.codeUnitAt(i);
    if (cu == 0x2C) {
      commas++;
    } else if (cu >= 0x30 && cu <= 0x39) {
      digits++;
    } else if (cu < 0x61 || cu > 0x7A) {
      return false;
    }
  }
  return commas * 20 >= text.length && digits * 4 >= text.length;
}

bool _isRleUnicodePropertyTable(String text) {
  var digits = 0;
  var hasUpper = false;
  var hasLower = false;
  for (var i = 0; i < text.length; i++) {
    final cu = text.codeUnitAt(i);
    if (cu >= 0x30 && cu <= 0x39) {
      digits++;
    } else if (cu >= 0x41 && cu <= 0x5A) {
      hasUpper = true;
    } else if (cu >= 0x61 && cu <= 0x7A) {
      hasLower = true;
    } else {
      return false;
    }
  }
  return hasUpper && hasLower && digits * 100 >= text.length * 35;
}

int _compareSamples(_BloatSample a, _BloatSample b) {
  final byBytes = b.bytes.compareTo(a.bytes);
  return byBytes != 0 ? byBytes : a.label.compareTo(b.label);
}

String _formatSamplePreview(String text) {
  final limit = text.length < _maxSamplePreviewChars
      ? text.length
      : _maxSamplePreviewChars;
  final buffer = StringBuffer();
  for (var i = 0; i < limit; i++) {
    final cu = text.codeUnitAt(i);
    buffer.writeCharCode(cu < 0x20 || cu > 0x7E ? 0x20 : cu);
  }
  if (text.length > _maxSamplePreviewChars) {
    buffer.write('...');
  }
  return buffer.toString();
}

int _scanBase64RunEnd(String text, int start) {
  var end = start;
  while (end < text.length && _isBase64BodyChar(text.codeUnitAt(end))) {
    end++;
  }
  var padding = 0;
  while (end < text.length && padding < 2 && text.codeUnitAt(end) == 0x3D) {
    end++;
    padding++;
  }
  return end;
}

bool _isBase64BodyChar(int cu) =>
    (cu >= 0x41 && cu <= 0x5A) ||
    (cu >= 0x61 && cu <= 0x7A) ||
    (cu >= 0x30 && cu <= 0x39) ||
    cu == 0x2B ||
    cu == 0x2F ||
    cu == 0x2D ||
    cu == 0x5F;

bool _isLikelyBase64Blob(String text, int start, int end) {
  final length = end - start;
  final hasPadding = text.codeUnitAt(end - 1) == 0x3D;
  if (hasPadding ? length % 4 != 0 : length % 4 == 1) {
    return false;
  }
  return _hasBase64CharacterMix(text, start, end, hasPadding: hasPadding);
}

const int _b64Upper = 1 << 0;
const int _b64Lower = 1 << 1;
const int _b64Digit = 1 << 2;
const int _b64StdSym = 1 << 3;
const int _b64UrlSym = 1 << 4;
const int _b64AlnumMask = _b64Upper | _b64Lower | _b64Digit;

bool _hasBase64CharacterMix(
  String text,
  int start,
  int end, {
  required bool hasPadding,
}) {
  var flags = hasPadding ? _b64StdSym : 0;
  for (var i = start; i < end; i++) {
    flags |= _base64CharFlag(text.codeUnitAt(i));
    if ((flags & _b64StdSym) != 0 && (flags & _b64AlnumMask) != 0) {
      return true;
    }
    if ((flags & (_b64UrlSym | _b64AlnumMask)) ==
        (_b64UrlSym | _b64AlnumMask)) {
      return true;
    }
  }
  return false;
}

int _base64CharFlag(int cu) {
  if (cu >= 0x41 && cu <= 0x5A) return _b64Upper;
  if (cu >= 0x61 && cu <= 0x7A) return _b64Lower;
  if (cu >= 0x30 && cu <= 0x39) return _b64Digit;
  if (cu == 0x2B || cu == 0x2F) return _b64StdSym;
  if (cu == 0x2D || cu == 0x5F) return _b64UrlSym;
  return 0;
}

bool _isSvgPathString(String text) {
  if (text.length < _minSvgPathLength || !_svgStartPattern.hasMatch(text)) {
    return false;
  }
  var hasDrawCommand = false;
  for (var i = 0; i < text.length; i++) {
    final cu = text.codeUnitAt(i);
    if (!_isSvgPathChar(cu)) return false;
    if (_isSvgDrawCommand(cu)) hasDrawCommand = true;
  }
  return hasDrawCommand;
}

bool _isSvgPathChar(int cu) =>
    (cu >= 0x30 && cu <= 0x39) ||
    cu == 0x20 ||
    cu == 0x09 ||
    cu == 0x0A ||
    cu == 0x0D ||
    cu == 0x2C ||
    cu == 0x2E ||
    cu == 0x2B ||
    cu == 0x2D ||
    cu == 0x4D ||
    cu == 0x6D ||
    cu == 0x45 ||
    cu == 0x65 ||
    _isSvgDrawCommand(cu);

bool _isSvgDrawCommand(int cu) => switch (cu) {
  0x4C || // L
  0x6C || // l
  0x48 || // H
  0x68 || // h
  0x56 || // V
  0x76 || // v
  0x43 || // C
  0x63 || // c
  0x53 || // S
  0x73 || // s
  0x51 || // Q
  0x71 || // q
  0x54 || // T
  0x74 || // t
  0x41 || // A
  0x61 || // a
  0x5A || // Z
  0x7A => true, // z
  _ => false,
};

bool _isGrammarOrLocaleCluster(String text) {
  if (text.length < _minGrammarLength) return false;
  return _hasGrammarScopes(text) ||
      _hasKeywordTable(text) ||
      _hasLocaleCluster(text);
}

bool _hasGrammarScopes(String text) {
  if (_countPresentMarkers(text, _grammarScopeMarkers) >= 2) {
    return true;
  }
  return _countPresentMarkers(text, _grammarStructureMarkers) >= 3;
}

int _countPresentMarkers(String text, List<String> markers) {
  var hits = 0;
  for (final marker in markers) {
    if (text.contains(marker)) hits++;
  }
  return hits;
}

bool _hasKeywordTable(String text) {
  if (text.length < 60) return false;
  final distinctKeywords = <String>{};
  var keywordTokens = 0;
  var totalTokens = 0;
  for (final match in _wordTokenPattern.allMatches(text)) {
    totalTokens++;
    final word = match.group(0)!;
    if (_programmingKeywords.contains(word)) {
      keywordTokens++;
      distinctKeywords.add(word);
    }
  }
  if (distinctKeywords.length >= 14) return true;
  return distinctKeywords.length >= 8 && keywordTokens * 2 >= totalTokens;
}

bool _hasLocaleCluster(String text) {
  if (text.length < 60) return false;
  if (_countPresentMarkers(text, _cldrSkeletonMarkers) >= 4) {
    return true;
  }
  return _countDistinctMatches(_localeCodePattern, text, 8) >= 8 ||
      _countDistinctMatches(_timezonePattern, text, 6) >= 6;
}

int _countDistinctMatches(RegExp pattern, String text, int stopAt) {
  final matches = <String>{};
  for (final match in pattern.allMatches(text)) {
    matches.add(match.group(0)!);
    if (matches.length >= stopAt) return matches.length;
  }
  return matches.length;
}
