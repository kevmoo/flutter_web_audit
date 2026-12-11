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
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:vm_snapshot_analysis/treemap.dart' show treemapFromJson;

import 'manifest.dart';

/// Subset of probes included when exporting instruction-size records.
enum TreemapFilter {
  /// Include all probes regardless of hit state.
  total,

  /// Include only probes whose byte in `__cov` is non-zero.
  hit,

  /// Include only probes whose byte in `__cov` is zero.
  unhit,
}

/// Dart DevTools App Size treemap JSON trees for total, hit, and unhit code.
final class DevToolsTreemapBundle {
  /// Full pre-instrumentation Wasm Code-section treemap (`total_wasm.json`).
  final Map<String, Object?> totalTreemap;

  /// Treemap containing only executed Wasm Code bytes (`hit_wasm.json`).
  final Map<String, Object?> hitTreemap;

  /// Treemap containing only zero-hit Wasm Code bytes (`unhit_wasm.json`).
  final Map<String, Object?> unhitTreemap;

  /// Creates an immutable [DevToolsTreemapBundle].
  const DevToolsTreemapBundle({
    required this.totalTreemap,
    required this.hitTreemap,
    required this.unhitTreemap,
  });

  /// Writes `total_wasm.json`, `hit_wasm.json`, and `unhit_wasm.json` into
  /// [outDir], ready to drop into Dart DevTools' App Size Analysis tab.
  void writeToDirectory(String outDir) {
    Directory(outDir).createSync(recursive: true);
    File(
      p.join(outDir, 'total_wasm.json'),
    ).writeAsStringSync(jsonEncode(totalTreemap));
    File(
      p.join(outDir, 'hit_wasm.json'),
    ).writeAsStringSync(jsonEncode(hitTreemap));
    File(
      p.join(outDir, 'unhit_wasm.json'),
    ).writeAsStringSync(jsonEncode(unhitTreemap));
  }
}

/// Combines one or more `__cov` epoch bitmaps into a cumulative union bitmap
/// where a probe byte is `1` if hit in any input snapshot.
Uint8List mergeHitBitmaps(Iterable<Uint8List> bitmaps) {
  final list = bitmaps.toList(growable: false);
  if (list.isEmpty) return Uint8List(0);
  if (list.length == 1) return Uint8List.fromList(list.single);
  final maxLength = list.fold<int>(
    0,
    (max, b) => b.length > max ? b.length : max,
  );
  final merged = Uint8List(maxLength);
  for (final bitmap in list) {
    for (var i = 0; i < bitmap.length; i++) {
      if (bitmap[i] != 0) merged[i] = 1;
    }
  }
  return merged;
}

/// Joins [manifest] with [hitBitmap] (and optional [baselineBitmap]) to produce
/// a ranked [CoverageReport].
CoverageReport buildCoverageReport(
  ProbeManifest manifest,
  Uint8List hitBitmap, {
  Uint8List? baselineBitmap,
}) {
  final grouped = _groupProbesByFunction(manifest.probes);

  final summaries = <FunctionCoverageSummary>[];
  var hitFunctions = 0;
  var hitProbes = 0;
  var newlyHitProbes = 0;
  var totalCodeBytes = 0;
  var hitCodeBytes = 0;
  var unhitCodeBytes = 0;
  var newlyHitCodeBytes = 0;

  for (final fnProbes in grouped.values) {
    final summary = _summarizeFunction(fnProbes, hitBitmap, baselineBitmap);
    summaries.add(summary);
    if (summary.functionHit) hitFunctions += 1;
    hitProbes += summary.hitProbes;
    newlyHitProbes += summary.newlyHitProbes;
    totalCodeBytes += summary.totalBytes;
    hitCodeBytes += summary.hitBytes;
    unhitCodeBytes += summary.unhitBytes;
    newlyHitCodeBytes += summary.newlyHitBytes;
  }

  summaries.sort(_compareFunctionSummaries);

  return CoverageReport(
    moduleName: manifest.moduleName,
    totalFunctions: summaries.length,
    hitFunctions: hitFunctions,
    totalProbes: manifest.probes.length,
    hitProbes: hitProbes,
    newlyHitProbes: newlyHitProbes,
    totalCodeBytes: totalCodeBytes,
    hitCodeBytes: hitCodeBytes,
    unhitCodeBytes: unhitCodeBytes,
    newlyHitCodeBytes: newlyHitCodeBytes,
    functions: List<FunctionCoverageSummary>.unmodifiable(summaries),
  );
}

/// Converts matching probes in [manifest] into `vm_snapshot_analysis`
/// `--print-instructions-sizes-to` JSON records.
List<Map<String, Object?>> buildInstructionSizesJson(
  ProbeManifest manifest,
  Uint8List hitBitmap, {
  TreemapFilter filter = TreemapFilter.total,
}) {
  final grouped = _groupProbesByFunction(manifest.probes);
  final functionUris = <int, String?>{
    for (final MapEntry(:key, :value) in grouped.entries)
      key: _selectRepresentativeProbe(value).fileUri,
  };

  final records = <Map<String, Object?>>[];
  for (final probe in manifest.probes) {
    if (probe.uninstrumentedBytes <= 0) continue;
    final isHit = _isProbeHit(hitBitmap, probe.id);
    if (!_matchesFilter(filter, isHit)) continue;

    final effectiveUri =
        functionUris[probe.definedFunctionOrdinal] ?? probe.fileUri;
    final (className, memberName) = _formatTreemapSymbol(probe);
    records.add({
      'l': _normalizeLibraryUri(effectiveUri, manifest.moduleName),
      'c': className,
      'n': memberName,
      's': probe.uninstrumentedBytes,
    });
  }
  return records;
}

/// Builds Dart DevTools App Size treemap JSON objects for total, hit, and unhit
/// Wasm Code-section bytes.
DevToolsTreemapBundle buildDevToolsTreemaps(
  ProbeManifest manifest,
  Uint8List hitBitmap,
) {
  final totalRaw = buildInstructionSizesJson(
    manifest,
    hitBitmap,
    filter: TreemapFilter.total,
  );
  final hitRaw = buildInstructionSizesJson(
    manifest,
    hitBitmap,
    filter: TreemapFilter.hit,
  );
  final unhitRaw = buildInstructionSizesJson(
    manifest,
    hitBitmap,
    filter: TreemapFilter.unhit,
  );

  return DevToolsTreemapBundle(
    totalTreemap: Map<String, Object?>.from(treemapFromJson(totalRaw)),
    hitTreemap: Map<String, Object?>.from(treemapFromJson(hitRaw)),
    unhitTreemap: Map<String, Object?>.from(treemapFromJson(unhitRaw)),
  );
}

FunctionCoverageSummary _summarizeFunction(
  List<ProbeRecord> fnProbes,
  Uint8List hitBitmap,
  Uint8List? baselineBitmap,
) {
  final primary = fnProbes.first;
  var functionHit = false;
  var totalBytes = 0;
  var hitBytes = 0;
  var unhitBytes = 0;
  var newlyHitBytes = 0;
  var hitProbes = 0;
  var newlyHitProbes = 0;

  for (final probe in fnProbes) {
    final isHit = _isProbeHit(hitBitmap, probe.id);
    final wasHit =
        baselineBitmap != null && _isProbeHit(baselineBitmap, probe.id);
    final isNewlyHit = baselineBitmap != null && isHit && !wasHit;

    if (probe.kind == ProbeKind.functionEntry && isHit) {
      functionHit = true;
    }
    totalBytes += probe.uninstrumentedBytes;
    if (isHit) {
      hitProbes += 1;
      hitBytes += probe.uninstrumentedBytes;
    } else {
      unhitBytes += probe.uninstrumentedBytes;
    }
    if (isNewlyHit) {
      newlyHitProbes += 1;
      newlyHitBytes += probe.uninstrumentedBytes;
    }
  }

  final locProbe = _selectRepresentativeProbe(fnProbes);

  return FunctionCoverageSummary(
    wasmFunctionIndex: primary.wasmFunctionIndex,
    definedFunctionOrdinal: primary.definedFunctionOrdinal,
    symbolName: primary.symbolName,
    fileUri: locProbe.fileUri,
    line: locProbe.line,
    column: locProbe.column,
    functionHit: functionHit,
    totalBytes: totalBytes,
    hitBytes: hitBytes,
    unhitBytes: unhitBytes,
    newlyHitBytes: newlyHitBytes,
    totalProbes: fnProbes.length,
    hitProbes: hitProbes,
    newlyHitProbes: newlyHitProbes,
  );
}

Map<int, List<ProbeRecord>> _groupProbesByFunction(List<ProbeRecord> probes) {
  final grouped = <int, List<ProbeRecord>>{};
  for (final probe in probes) {
    (grouped[probe.definedFunctionOrdinal] ??= <ProbeRecord>[]).add(probe);
  }
  return grouped;
}

ProbeRecord _selectRepresentativeProbe(List<ProbeRecord> fnProbes) {
  final primary = fnProbes.first;
  final cleanTarget = _stripSymbolAnnotations(primary.symbolName);
  final (_, targetMember) = _splitClassAndMember(cleanTarget);

  ProbeRecord? firstSymbolSdk;
  ProbeRecord? firstNonSdk;
  ProbeRecord? firstMapped;

  for (final probe in fnProbes) {
    final uri = probe.fileUri;
    if (uri == null) continue;
    firstMapped ??= probe;
    final isSdk = _isSdkUri(uri);
    if (!isSdk) firstNonSdk ??= probe;
    if (_matchesSymbol(probe.sourceSymbolName, cleanTarget, targetMember)) {
      if (!isSdk) return probe;
      firstSymbolSdk ??= probe;
    }
  }
  return firstSymbolSdk ?? firstNonSdk ?? firstMapped ?? primary;
}

bool _matchesSymbol(
  String? sourceSymbol,
  String cleanTarget,
  String targetMember,
) {
  if (sourceSymbol == null || sourceSymbol.isEmpty) return false;
  if (sourceSymbol == cleanTarget || sourceSymbol == targetMember) return true;
  final (_, sourceMember) = _splitClassAndMember(sourceSymbol);
  return sourceMember == targetMember;
}

String _stripSymbolAnnotations(String symbol) {
  final withoutNew = symbol.startsWith('new ') ? symbol.substring(4) : symbol;
  final paren = withoutNew.indexOf(' (');
  return paren == -1 ? withoutNew : withoutNew.substring(0, paren);
}

bool _isSdkUri(String uri) =>
    uri.startsWith('org-dartlang-sdk:///') || uri.startsWith('dart:');

int _compareFunctionSummaries(
  FunctionCoverageSummary a,
  FunctionCoverageSummary b,
) {
  final byUnhit = b.unhitBytes.compareTo(a.unhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.totalBytes.compareTo(a.totalBytes);
  if (byTotal != 0) return byTotal;
  return a.wasmFunctionIndex.compareTo(b.wasmFunctionIndex);
}

bool _isProbeHit(Uint8List bitmap, int id) =>
    id >= 0 && id < bitmap.length && bitmap[id] != 0;

bool _matchesFilter(TreemapFilter filter, bool isHit) => switch (filter) {
  TreemapFilter.total => true,
  TreemapFilter.hit => isHit,
  TreemapFilter.unhit => !isHit,
};

String _normalizeLibraryUri(String? rawUri, String moduleName) {
  if (rawUri == null || rawUri.isEmpty) return 'wasm:$moduleName';
  if (rawUri.startsWith('package:') || rawUri.startsWith('dart:')) {
    return rawUri;
  }
  if (rawUri.startsWith('org-dartlang-sdk:///')) {
    return 'dart-sdk/${rawUri.substring('org-dartlang-sdk:///'.length)}';
  }
  if (rawUri.startsWith('file://')) {
    final parsed = Uri.tryParse(rawUri);
    if (parsed != null && parsed.path.isNotEmpty) {
      final trimmed = parsed.path.startsWith('/')
          ? parsed.path.substring(1)
          : parsed.path;
      if (trimmed.isNotEmpty) return trimmed;
    }
  }
  return rawUri;
}

(String className, String memberName) _formatTreemapSymbol(ProbeRecord probe) {
  final (className, baseMember) = _splitClassAndMember(probe.symbolName);
  if (probe.kind == ProbeKind.functionEntry) {
    return (className, baseMember);
  }
  final lineSuffix = probe.line == null ? '' : ' L${probe.line}';
  return (
    className,
    '$baseMember [${probe.kind.wireName}$lineSuffix #${probe.id}]',
  );
}

(String className, String memberName) _splitClassAndMember(String rawSymbol) {
  if (rawSymbol.startsWith('new ')) {
    final rest = rawSymbol.substring(4);
    final dot = rest.indexOf('.');
    if (dot == -1) return (rest, '$rest.new');
    return (rest.substring(0, dot), rawSymbol);
  }
  final dot = rawSymbol.indexOf('.');
  if (dot > 0 && !rawSymbol.substring(0, dot).contains(' ')) {
    return (rawSymbol.substring(0, dot), rawSymbol.substring(dot + 1));
  }
  return ('', rawSymbol);
}
