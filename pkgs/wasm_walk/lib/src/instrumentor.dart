// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright
//       notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//     * Neither the name of Google LLC nor the names of its contributors may
//       be used to endorse or promote products derived from this software
//       without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import 'manifest.dart';
import 'third_party/wasm_builder/source_map.dart'
    show
        DebugInfoReader,
        DebugInfoTables,
        DebugInfoWriter,
        SourceMapBuilder,
        SourceMapDecoder;
import 'third_party/wasm_builder/wasm_builder.dart' as w;

/// WebAssembly page size in bytes (`64 KiB`).
const int wasmPageBytes = 65536;

/// Configuration options for post-compile WebAssembly instrumentation.
final class InstrumentOptions {
  /// Exported linear memory name used for 1-byte probe counters.
  final String coverageExportName;

  /// Whether to instrument inner control-flow blocks in addition to functions.
  final bool instrumentBlocks;

  /// Creates [InstrumentOptions].
  const InstrumentOptions({
    this.coverageExportName = '__cov',
    this.instrumentBlocks = true,
  });
}

/// Exception thrown when an input `.wasm` module already exports the target
/// coverage linear memory.
final class AlreadyInstrumentedException implements Exception {
  /// Exported coverage memory name that collided.
  final String coverageExportName;

  /// Creates an [AlreadyInstrumentedException].
  const AlreadyInstrumentedException(this.coverageExportName);

  @override
  String toString() =>
      'Module already exports "$coverageExportName"; '
      'refusing to double-instrument.';
}

/// Output produced by [instrumentWasmBytes].
final class InstrumentationResult {
  /// Instrumented `.wasm` binary bytes.
  final Uint8List wasmBytes;

  /// Updated Source Map v3 JSON aligned to [wasmBytes], if mapped.
  final Map<String, Object?>? sourceMapJson;

  /// Static probe manifest describing every probe offset and byte attribution.
  final ProbeManifest manifest;

  /// Creates an immutable [InstrumentationResult].
  const InstrumentationResult({
    required this.wasmBytes,
    required this.manifest,
    this.sourceMapJson,
  });
}

/// Instruments [wasmBytes] in memory without shifting function or table
/// indices.
InstrumentationResult instrumentWasmBytes(
  Uint8List wasmBytes, {
  Map<String, Object?>? sourceMapJson,
  String? moduleNameOverride,
  Uri? outputSourceMapUrl,
  InstrumentOptions options = const InstrumentOptions(),
}) {
  final decoder = sourceMapJson == null
      ? null
      : SourceMapDecoder.fromJson(Map<String, dynamic>.from(sourceMapJson));
  final module = w.Module.deserialize(
    w.Deserializer(wasmBytes),
    debugInfoDeserializer: decoder,
  );
  _ensureNotAlreadyInstrumented(module, options.coverageExportName);

  final definedFunctions = module.functions.defined;
  final expectedProbes = _countModuleProbes(
    definedFunctions,
    instrumentBlocks: options.instrumentBlocks,
  );
  final pages = math.max(
    1,
    (expectedProbes + wasmPageBytes - 1) ~/ wasmPageBytes,
  );
  final covMemory = _appendCoverageMemory(
    module,
    exportName: options.coverageExportName,
    pages: pages,
  );

  final probes = <ProbeRecord>[];
  var uninstrumentedCodeBytes = 0;
  for (var ordinal = 0; ordinal < definedFunctions.length; ordinal++) {
    uninstrumentedCodeBytes += _instrumentFunction(
      definedFunctions[ordinal],
      ordinal: ordinal,
      covMemory: covMemory,
      debugTables: module.debugInfoTables,
      instrumentBlocks: options.instrumentBlocks,
      probesOut: probes,
    );
  }
  assert(probes.length == expectedProbes);

  if (outputSourceMapUrl != null) {
    module.sourceMapUrl = outputSourceMapUrl;
  }

  final serializer = w.Serializer();
  final mapBuilder = module.debugInfoTables == null
      ? null
      : SourceMapBuilder(module.debugInfoTables);
  module.serialize(serializer, mapBuilder);
  final outBytes = serializer.data;
  final rawName = moduleNameOverride ?? module.moduleName;
  final resolvedModuleName = (rawName != null && rawName.isNotEmpty)
      ? rawName
      : 'wasm_module';

  final manifest = ProbeManifest(
    moduleName: resolvedModuleName,
    coverageExportName: options.coverageExportName,
    coverageMemoryIndex: covMemory.index,
    coveragePages: pages,
    originalWasmBytes: wasmBytes.length,
    instrumentedWasmBytes: outBytes.length,
    uninstrumentedCodeBytes: uninstrumentedCodeBytes,
    probes: List<ProbeRecord>.unmodifiable(probes),
  );

  return InstrumentationResult(
    wasmBytes: outBytes,
    sourceMapJson: mapBuilder?.toJson(),
    manifest: manifest,
  );
}

/// Reads [inputWasmPath] (and optional `.wasm.map`), writes the instrumented
/// `.wasm`, `.wasm.map`, and `probe_manifest.json`, and returns the result.
InstrumentationResult instrumentWasmFile({
  required String inputWasmPath,
  required String outputWasmPath,
  String? manifestPath,
  String? sourceMapPath,
  InstrumentOptions options = const InstrumentOptions(),
}) {
  final inputFile = File(inputWasmPath);
  if (!inputFile.existsSync()) {
    throw FileSystemException('Input Wasm file does not exist', inputWasmPath);
  }
  final wasmBytes = inputFile.readAsBytesSync();
  final resolvedMapFile = _resolveInputSourceMap(
    inputWasmPath: inputWasmPath,
    wasmBytes: wasmBytes,
    explicitSourceMapPath: sourceMapPath,
  );
  final mapJson = resolvedMapFile == null
      ? null
      : jsonDecode(resolvedMapFile.readAsStringSync()) as Map<String, Object?>;

  final outputMapFile = mapJson == null ? null : File('$outputWasmPath.map');
  final result = instrumentWasmBytes(
    wasmBytes,
    sourceMapJson: mapJson,
    moduleNameOverride: p.basename(inputWasmPath),
    outputSourceMapUrl: outputMapFile == null
        ? null
        : Uri.parse(p.basename(outputMapFile.path)),
    options: options,
  );

  final outFile = File(outputWasmPath);
  outFile.parent.createSync(recursive: true);
  outFile.writeAsBytesSync(result.wasmBytes);

  if (outputMapFile != null && result.sourceMapJson != null) {
    outputMapFile.writeAsStringSync(jsonEncode(result.sourceMapJson));
  }

  final outManifestPath =
      manifestPath ?? p.join(p.dirname(outputWasmPath), 'probe_manifest.json');
  final manifestFile = File(outManifestPath);
  manifestFile.parent.createSync(recursive: true);
  manifestFile.writeAsStringSync('${result.manifest.encodeJson()}\n');

  return result;
}

void _ensureNotAlreadyInstrumented(w.Module module, String exportName) {
  for (final export in module.exports.exported) {
    if (export.name == exportName) {
      throw AlreadyInstrumentedException(exportName);
    }
  }
}

w.DefinedMemory _appendCoverageMemory(
  w.Module module, {
  required String exportName,
  required int pages,
}) {
  final memoryIndex =
      module.memories.imported.length + module.memories.defined.length;
  final memory = w.DefinedMemory(
    module,
    w.FinalizableIndex()..value = memoryIndex,
    false,
    pages,
    pages,
  );
  module.memories.defined.add(memory);
  module.exports.exported.add(w.MemoryExport(exportName, memory));
  return memory;
}

int _countModuleProbes(
  List<w.DefinedFunction> functions, {
  required bool instrumentBlocks,
}) {
  var total = 0;
  for (final fn in functions) {
    total += 1;
    if (!instrumentBlocks) continue;
    final instructions = fn.body.instructions;
    for (var i = 0; i < instructions.length; i++) {
      if (_blockBoundaryAfter(instructions, i) != null) {
        total += 1;
      }
    }
  }
  return total;
}

ProbeKind? _blockBoundaryAfter(List<w.Instruction> instructions, int index) {
  final instr = instructions[index];
  if (instr is w.BeginNoEffectIf ||
      instr is w.BeginOneOutputIf ||
      instr is w.BeginFunctionIf) {
    return ProbeKind.ifThen;
  }
  if (instr is w.Else) {
    return ProbeKind.ifElse;
  }
  if (instr is w.BeginNoEffectLoop ||
      instr is w.BeginOneOutputLoop ||
      instr is w.BeginFunctionLoop) {
    return ProbeKind.loopHeader;
  }
  if (instr is w.CatchLegacy || instr is w.CatchAllLegacy) {
    return ProbeKind.catchHandler;
  }
  if ((instr is w.End || _isConditionalBranch(instr)) &&
      index + 1 < instructions.length &&
      !_isBlockCloserOrAlt(instructions[index + 1])) {
    return ProbeKind.continuation;
  }
  return null;
}

bool _isConditionalBranch(w.Instruction instr) =>
    instr is w.BrIf ||
    instr is w.BrOnNull ||
    instr is w.BrOnNonNull ||
    instr is w.BrOnCast ||
    instr is w.BrOnCastFail;

bool _isBlockCloserOrAlt(w.Instruction instr) =>
    instr is w.End ||
    instr is w.Else ||
    instr is w.CatchLegacy ||
    instr is w.CatchAllLegacy;

int _instrumentFunction(
  w.DefinedFunction function, {
  required int ordinal,
  required w.DefinedMemory covMemory,
  required DebugInfoTables? debugTables,
  required bool instrumentBlocks,
  required List<ProbeRecord> probesOut,
}) {
  final originalBody = function.body;
  final originalInstructions = originalBody.instructions;
  final totalFunctionBytes = _serializedSize(function);
  final instructionSizes = _measureInstructionSizes(originalInstructions);
  final sumInstrBytes = instructionSizes.fold<int>(0, (a, b) => a + b);
  final headerAndLocalsBytes = totalFunctionBytes - sumInstrBytes;

  final debugBytes = originalBody.debugInfo;
  final reader = (debugBytes != null && debugBytes.isNotEmpty)
      ? DebugInfoReader(debugBytes, debugTables)
      : null;
  final writer = reader == null ? null : DebugInfoWriter(debugTables);

  final outInstructions = <w.Instruction>[];
  final entryProbeId = probesOut.length;
  final segments = <_OpenSegment>[];

  void startSegment(ProbeKind kind, int initialBytes) {
    final probeId = entryProbeId + segments.length;
    _appendProbeSequence(outInstructions, covMemory, probeId);
    segments.add(
      _OpenSegment(
        id: probeId,
        kind: kind,
        bytes: initialBytes,
        location: _currentSourceSnapshot(reader),
      ),
    );
  }

  startSegment(ProbeKind.functionEntry, headerAndLocalsBytes);

  for (var i = 0; i < originalInstructions.length; i++) {
    _syncDebugPosition(reader, writer, i, outInstructions.length);
    final current = segments.last;
    current.location ??= _currentSourceSnapshot(reader);
    current.bytes += instructionSizes[i];
    outInstructions.add(originalInstructions[i]);

    if (instrumentBlocks) {
      final nextKind = _blockBoundaryAfter(originalInstructions, i);
      if (nextKind != null) {
        startSegment(nextKind, 0);
      }
    }
  }

  final symbolName = _resolveFunctionSymbolName(function, segments);
  for (final seg in segments) {
    final loc = seg.location ?? segments.first.location;
    probesOut.add(
      ProbeRecord(
        id: seg.id,
        wasmFunctionIndex: function.index,
        definedFunctionOrdinal: ordinal,
        parentFunctionProbeId: entryProbeId,
        kind: seg.kind,
        symbolName: symbolName,
        fileUri: loc?.fileUri,
        line: loc?.line,
        column: loc?.column,
        sourceSymbolName: loc?.symbolName,
        uninstrumentedBytes: seg.bytes,
      ),
    );
  }

  function.body = w.Instructions(
    originalBody.locals,
    originalBody.localNames,
    outInstructions,
    null,
    const [],
    writer?.build(),
  );
  return totalFunctionBytes;
}

void _appendProbeSequence(
  List<w.Instruction> out,
  w.DefinedMemory covMemory,
  int probeId,
) {
  out
    ..add(w.I32Const(0))
    ..add(w.I32Const(1))
    ..add(
      w.I32Store8(w.MemoryOffsetAlign(covMemory, offset: probeId, align: 0)),
    );
}

void _syncDebugPosition(
  DebugInfoReader? reader,
  DebugInfoWriter? writer,
  int oldIndex,
  int newIndex,
) {
  if (reader == null || writer == null) return;
  if (!reader.moveUntil(oldIndex)) return;
  if (reader.hasSourcePosition) {
    writer.setSourcePositionWithIndices(
      newIndex,
      reader.fileIndex,
      reader.line,
      reader.col,
      reader.nameIndex,
    );
  } else {
    writer.clearSourcePosition(newIndex);
  }
}

_SourceSnapshot? _currentSourceSnapshot(DebugInfoReader? reader) {
  if (reader == null || !reader.hasSourcePosition) return null;
  return _SourceSnapshot(
    fileUri: reader.fileUri.toString(),
    line: reader.line + 1,
    column: reader.col + 1,
    symbolName: reader.name,
  );
}

String _resolveFunctionSymbolName(
  w.DefinedFunction function,
  List<_OpenSegment> segments,
) {
  final raw = function.functionName;
  if (raw != null && raw.isNotEmpty) return raw;
  final inferred = _inferSourceSymbolName(segments);
  if (inferred != null) {
    return '$inferred (wasm-function[${function.index}])';
  }
  return 'wasm-function[${function.index}]';
}

String? _inferSourceSymbolName(List<_OpenSegment> segments) {
  String? sdkFallback;
  for (final seg in segments) {
    final loc = seg.location;
    final name = loc?.symbolName;
    if (loc == null || name == null || name.isEmpty) continue;
    if (!_isSdkSourceUri(loc.fileUri)) return name;
    sdkFallback ??= name;
  }
  return sdkFallback;
}

bool _isSdkSourceUri(String uri) =>
    uri.startsWith('org-dartlang-sdk:///') || uri.startsWith('dart:');

int _serializedSize(w.Serializable item) {
  final s = w.Serializer();
  item.serialize(s);
  return s.offset;
}

List<int> _measureInstructionSizes(List<w.Instruction> instructions) => [
  for (final instr in instructions) _serializedSize(instr),
];

File? _resolveInputSourceMap({
  required String inputWasmPath,
  required Uint8List wasmBytes,
  String? explicitSourceMapPath,
}) {
  if (explicitSourceMapPath != null) {
    final file = File(explicitSourceMapPath);
    if (!file.existsSync()) {
      throw FileSystemException(
        'Explicit source map does not exist',
        explicitSourceMapPath,
      );
    }
    return file;
  }

  final adjacent = File('$inputWasmPath.map');
  if (adjacent.existsSync()) return adjacent;

  final embeddedUrl = w.Module.deserializeSourceMapUrl(
    w.Deserializer(wasmBytes),
  );
  if (embeddedUrl == null) return null;
  return _resolveEmbeddedSourceMapFile(inputWasmPath, embeddedUrl);
}

File? _resolveEmbeddedSourceMapFile(String inputWasmPath, Uri embeddedUrl) {
  if (embeddedUrl.path.isEmpty ||
      embeddedUrl.path.contains('%00') ||
      embeddedUrl.path.contains('\x00')) {
    return null;
  }
  if (embeddedUrl.isScheme('file')) {
    if (embeddedUrl.hasAuthority && embeddedUrl.host.isNotEmpty) return null;
    final cleanUri = Uri(scheme: 'file', path: embeddedUrl.path);
    final file = File(cleanUri.toFilePath());
    return file.existsSync() ? file : null;
  }
  if (!embeddedUrl.hasScheme &&
      !embeddedUrl.hasAuthority &&
      !embeddedUrl.hasAbsolutePath) {
    final relativePath = p.fromUri(Uri(path: embeddedUrl.path));
    final file = File(p.join(p.dirname(inputWasmPath), relativePath));
    return file.existsSync() ? file : null;
  }
  return null;
}

final class _SourceSnapshot {
  final String fileUri;
  final int line;
  final int column;
  final String? symbolName;

  const _SourceSnapshot({
    required this.fileUri,
    required this.line,
    required this.column,
    this.symbolName,
  });
}

final class _OpenSegment {
  final int id;
  final ProbeKind kind;
  int bytes;
  _SourceSnapshot? location;

  _OpenSegment({
    required this.id,
    required this.kind,
    required this.bytes,
    this.location,
  });
}
