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

/// Structural location kind of an injected WebAssembly coverage probe.
enum ProbeKind {
  /// Entry of a `DefinedFunction`.
  functionEntry('function'),

  /// Entry of the `then` arm of a structured `if` instruction.
  ifThen('if_then'),

  /// Entry of the `else` arm of a structured `if` instruction.
  ifElse('if_else'),

  /// Entry of a structured `loop` body.
  loopHeader('loop'),

  /// Entry of a legacy `catch` or `catch_all` handler.
  catchHandler('catch'),

  /// Post-`end` or post-conditional-branch (`br_if`, `br_on_*`) continuation.
  continuation('continuation');

  /// Wire string stored in `probe_manifest.json`.
  final String wireName;

  const ProbeKind(this.wireName);

  /// Parses [wire] back into a [ProbeKind].
  static ProbeKind fromWire(String wire) {
    for (final kind in values) {
      if (kind.wireName == wire) return kind;
    }
    throw FormatException('Unknown ProbeKind wire value: "$wire".');
  }
}

/// Static metadata and pre-instrumentation byte attribution for a single probe.
final class ProbeRecord {
  /// Zero-based probe index and byte offset inside the `__cov` linear memory.
  final int id;

  /// Module-wide WebAssembly function index (`imported.length + ordinal`).
  final int wasmFunctionIndex;

  /// Zero-based index within `module.functions.defined`.
  final int definedFunctionOrdinal;

  /// Probe ID of the enclosing [ProbeKind.functionEntry] probe.
  final int parentFunctionProbeId;

  /// Structural location of this probe.
  final ProbeKind kind;

  /// Function name from the Wasm `name` custom section, or `wasm-function[N]`.
  final String symbolName;

  /// Source file URI resolved from the input `.wasm.map`, if mapped.
  final String? fileUri;

  /// One-based source line number resolved from `.wasm.map`, if mapped.
  final int? line;

  /// One-based source column number resolved from `.wasm.map`, if mapped.
  final int? column;

  /// Optional inlined or local symbol name from `.wasm.map` `names`.
  final String? sourceSymbolName;

  /// Exact pre-instrumentation Code-section byte size owned by this segment.
  final int uninstrumentedBytes;

  /// Creates an immutable [ProbeRecord].
  const ProbeRecord({
    required this.id,
    required this.wasmFunctionIndex,
    required this.definedFunctionOrdinal,
    required this.parentFunctionProbeId,
    required this.kind,
    required this.symbolName,
    required this.uninstrumentedBytes,
    this.fileUri,
    this.line,
    this.column,
    this.sourceSymbolName,
  });

  /// Deserializes a [ProbeRecord] from JSON.
  factory ProbeRecord.fromJson(Map<String, Object?> json) => ProbeRecord(
    id: json['id'] as int,
    wasmFunctionIndex: json['wasmFunctionIndex'] as int,
    definedFunctionOrdinal: json['definedFunctionOrdinal'] as int,
    parentFunctionProbeId: json['parentFunctionProbeId'] as int,
    kind: ProbeKind.fromWire(json['kind'] as String),
    symbolName: json['symbolName'] as String,
    fileUri: json['fileUri'] as String?,
    line: json['line'] as int?,
    column: json['column'] as int?,
    sourceSymbolName: json['sourceSymbolName'] as String?,
    uninstrumentedBytes: json['uninstrumentedBytes'] as int,
  );

  /// Serializes this [ProbeRecord] to JSON.
  Map<String, Object?> toJson() => {
    'id': id,
    'wasmFunctionIndex': wasmFunctionIndex,
    'definedFunctionOrdinal': definedFunctionOrdinal,
    'parentFunctionProbeId': parentFunctionProbeId,
    'kind': kind.wireName,
    'symbolName': symbolName,
    if (fileUri != null) 'fileUri': fileUri,
    if (line != null) 'line': line,
    if (column != null) 'column': column,
    if (sourceSymbolName != null) 'sourceSymbolName': sourceSymbolName,
    'uninstrumentedBytes': uninstrumentedBytes,
  };
}

/// Complete manifest emitted alongside an instrumented `.wasm` binary.
final class ProbeManifest {
  /// Schema version for forward compatibility.
  static const int currentVersion = 1;

  /// Module name from the Wasm `name` section or input filename.
  final String moduleName;

  /// Exported linear memory name holding 1-byte probe counters (`__cov`).
  final String coverageExportName;

  /// Zero-based Wasm memory index of [coverageExportName] (`0` or higher).
  final int coverageMemoryIndex;

  /// Number of `64 KiB` Wasm pages allocated for [coverageExportName].
  final int coveragePages;

  /// Byte length of the uninstrumented `.wasm` binary.
  final int originalWasmBytes;

  /// Byte length of the instrumented `.wasm` binary.
  final int instrumentedWasmBytes;

  /// Total pre-instrumentation Code-section bytes summed across [probes].
  final int uninstrumentedCodeBytes;

  /// Ordered probe table (`probes[i].id == i`).
  final List<ProbeRecord> probes;

  /// Creates an immutable [ProbeManifest].
  const ProbeManifest({
    required this.moduleName,
    required this.coverageExportName,
    required this.coverageMemoryIndex,
    required this.coveragePages,
    required this.originalWasmBytes,
    required this.instrumentedWasmBytes,
    required this.uninstrumentedCodeBytes,
    required this.probes,
  });

  /// Deserializes a [ProbeManifest] from a JSON map.
  factory ProbeManifest.fromJson(Map<String, Object?> json) {
    final version = json['version'] as int?;
    if (version != currentVersion) {
      throw FormatException(
        'Unsupported ProbeManifest version: $version '
        '(expected $currentVersion).',
      );
    }
    final rawProbes = json['probes'] as List<Object?>;
    return ProbeManifest(
      moduleName: json['moduleName'] as String,
      coverageExportName: json['coverageExportName'] as String,
      coverageMemoryIndex: json['coverageMemoryIndex'] as int,
      coveragePages: json['coveragePages'] as int,
      originalWasmBytes: json['originalWasmBytes'] as int,
      instrumentedWasmBytes: json['instrumentedWasmBytes'] as int,
      uninstrumentedCodeBytes: json['uninstrumentedCodeBytes'] as int,
      probes: List<ProbeRecord>.unmodifiable([
        for (final item in rawProbes)
          ProbeRecord.fromJson(item! as Map<String, Object?>),
      ]),
    );
  }

  /// Decodes a [ProbeManifest] from a JSON string.
  factory ProbeManifest.decodeJson(String source) =>
      ProbeManifest.fromJson(jsonDecode(source) as Map<String, Object?>);

  /// Serializes this [ProbeManifest] to a JSON map.
  Map<String, Object?> toJson() => {
    'version': currentVersion,
    'moduleName': moduleName,
    'coverageExportName': coverageExportName,
    'coverageMemoryIndex': coverageMemoryIndex,
    'coveragePages': coveragePages,
    'originalWasmBytes': originalWasmBytes,
    'instrumentedWasmBytes': instrumentedWasmBytes,
    'uninstrumentedCodeBytes': uninstrumentedCodeBytes,
    'probes': [for (final probe in probes) probe.toJson()],
  };

  /// Encodes this [ProbeManifest] as formatted JSON text.
  String encodeJson({bool pretty = true}) => pretty
      ? const JsonEncoder.withIndent('  ').convert(toJson())
      : jsonEncode(toJson());
}

/// Aggregated coverage and byte attribution for a single defined Wasm function.
final class FunctionCoverageSummary {
  /// Module-wide WebAssembly function index.
  final int wasmFunctionIndex;

  /// Zero-based index within `module.functions.defined`.
  final int definedFunctionOrdinal;

  /// Function symbol name.
  final String symbolName;

  /// Primary mapped source file URI, if available.
  final String? fileUri;

  /// One-based primary source line, if available.
  final int? line;

  /// One-based primary source column, if available.
  final int? column;

  /// Whether the function's entry probe was hit at least once.
  final bool functionHit;

  /// Total pre-instrumentation Code-section bytes owned by this function.
  final int totalBytes;

  /// Pre-instrumentation bytes in segments whose probes were hit.
  final int hitBytes;

  /// Pre-instrumentation bytes in segments whose probes were never hit.
  final int unhitBytes;

  /// Pre-instrumentation bytes newly hit relative to an optional baseline.
  final int newlyHitBytes;

  /// Total probes inside this function (including entry).
  final int totalProbes;

  /// Number of hit probes inside this function.
  final int hitProbes;

  /// Number of probes newly hit relative to an optional baseline epoch.
  final int newlyHitProbes;

  /// Creates an immutable [FunctionCoverageSummary].
  const FunctionCoverageSummary({
    required this.wasmFunctionIndex,
    required this.definedFunctionOrdinal,
    required this.symbolName,
    required this.functionHit,
    required this.totalBytes,
    required this.hitBytes,
    required this.unhitBytes,
    required this.newlyHitBytes,
    required this.totalProbes,
    required this.hitProbes,
    required this.newlyHitProbes,
    this.fileUri,
    this.line,
    this.column,
  });

  /// Serializes this function summary to JSON.
  Map<String, Object?> toJson() => {
    'wasmFunctionIndex': wasmFunctionIndex,
    'definedFunctionOrdinal': definedFunctionOrdinal,
    'symbolName': symbolName,
    if (fileUri != null) 'fileUri': fileUri,
    if (line != null) 'line': line,
    if (column != null) 'column': column,
    'functionHit': functionHit,
    'totalBytes': totalBytes,
    'hitBytes': hitBytes,
    'unhitBytes': unhitBytes,
    'newlyHitBytes': newlyHitBytes,
    'totalProbes': totalProbes,
    'hitProbes': hitProbes,
    'newlyHitProbes': newlyHitProbes,
  };
}

/// Module-wide coverage summary joining a [ProbeManifest] with hit bitmaps.
final class CoverageReport {
  /// Module name from the manifest.
  final String moduleName;

  /// Total defined functions in the module.
  final int totalFunctions;

  /// Number of defined functions whose entry probe was hit.
  final int hitFunctions;

  /// Total probes in the manifest.
  final int totalProbes;

  /// Number of hit probes in the snapshot.
  final int hitProbes;

  /// Number of newly hit probes compared to an optional baseline bitmap.
  final int newlyHitProbes;

  /// Total pre-instrumentation Code-section bytes across all functions.
  final int totalCodeBytes;

  /// Pre-instrumentation Code-section bytes in hit segments.
  final int hitCodeBytes;

  /// Pre-instrumentation Code-section bytes in zero-hit segments.
  final int unhitCodeBytes;

  /// Pre-instrumentation Code-section bytes newly hit since baseline.
  final int newlyHitCodeBytes;

  /// Per-function coverage summaries sorted by descending `unhitBytes`.
  final List<FunctionCoverageSummary> functions;

  /// Creates an immutable [CoverageReport].
  const CoverageReport({
    required this.moduleName,
    required this.totalFunctions,
    required this.hitFunctions,
    required this.totalProbes,
    required this.hitProbes,
    required this.newlyHitProbes,
    required this.totalCodeBytes,
    required this.hitCodeBytes,
    required this.unhitCodeBytes,
    required this.newlyHitCodeBytes,
    required this.functions,
  });

  /// Number of defined functions with zero entry hits.
  int get unhitFunctions => totalFunctions - hitFunctions;

  /// Number of probes with zero hits.
  int get unhitProbes => totalProbes - hitProbes;

  /// Serializes this [CoverageReport] to a JSON map.
  Map<String, Object?> toJson() => {
    'moduleName': moduleName,
    'totalFunctions': totalFunctions,
    'hitFunctions': hitFunctions,
    'unhitFunctions': unhitFunctions,
    'totalProbes': totalProbes,
    'hitProbes': hitProbes,
    'unhitProbes': unhitProbes,
    'newlyHitProbes': newlyHitProbes,
    'totalCodeBytes': totalCodeBytes,
    'hitCodeBytes': hitCodeBytes,
    'unhitCodeBytes': unhitCodeBytes,
    'newlyHitCodeBytes': newlyHitCodeBytes,
    'functions': [for (final fn in functions) fn.toJson()],
  };

  /// Formats a human-readable Markdown/CLI summary of cold code bytes.
  String formatSummary({int topFunctions = 15}) {
    final pctHit = totalCodeBytes == 0
        ? '0.0'
        : (hitCodeBytes * 100 / totalCodeBytes).toStringAsFixed(1);
    final pctUnhit = totalCodeBytes == 0
        ? '0.0'
        : (unhitCodeBytes * 100 / totalCodeBytes).toStringAsFixed(1);
    final buf = StringBuffer()
      ..writeln('Module: $moduleName')
      ..writeln(
        'Functions: $hitFunctions / $totalFunctions hit '
        '($unhitFunctions cold)',
      )
      ..writeln('Probes: $hitProbes / $totalProbes hit ($unhitProbes cold)')
      ..writeln(
        'Code bytes: $hitCodeBytes B hit ($pctHit%), '
        '$unhitCodeBytes B unhit ($pctUnhit%) of $totalCodeBytes B',
      );
    if (newlyHitProbes > 0) {
      buf.writeln(
        'Epoch delta: +$newlyHitProbes newly hit probes '
        '(+$newlyHitCodeBytes B)',
      );
    }

    final coldFunctions = functions
        .where((f) => f.unhitBytes > 0)
        .take(topFunctions);
    if (coldFunctions.isNotEmpty) {
      buf.writeln('\nTop unhit functions by Wasm Code bytes:');
      for (final fn in coldFunctions) {
        final state = fn.functionHit ? 'partial' : '0-hit';
        final loc = _formatLocation(fn.fileUri, fn.line, fn.column);
        buf.writeln(
          '  ${fn.unhitBytes.toString().padLeft(7)} B [$state] '
          '${fn.symbolName}$loc',
        );
      }
    }
    return buf.toString().trimRight();
  }
}

String _formatLocation(String? uri, int? line, int? col) {
  if (uri == null) return '';
  if (line == null) return ' ($uri)';
  if (col == null) return ' ($uri:$line)';
  return ' ($uri:$line:$col)';
}
