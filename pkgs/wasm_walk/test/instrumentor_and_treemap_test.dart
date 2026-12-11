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
import 'package:test/test.dart';
import 'package:wasm_walk/src/third_party/wasm_builder/wasm_builder.dart' as w;
import 'package:wasm_walk/wasm_walk.dart';

Uint8List _buildMultiMemorySyntheticWasm({Uri? sourceMapUrl}) {
  final builder = w.ModuleBuilder('skwasm_synthetic', sourceMapUrl);
  // Simulate Flutter Skwasm importing renderer linear memory at index 0.
  builder.memories.import('ffi', 'memory', false, 1, 4);

  final hostLogType = builder.types.defineFunction(const [
    w.NumType.i32,
  ], const <w.ValueType>[]);
  final hostLog = builder.functions.import('env', 'log', hostLogType);

  final branchFnType = builder.types.defineFunction(
    const [w.NumType.i32],
    const [w.NumType.i32],
  );
  final branchFn = builder.functions.define(branchFnType, 'Widget.buildBranch');
  branchFn.body
    ..local_get(branchFn.locals.first)
    ..i32_eqz()
    ..if_(const <w.ValueType>[], const [w.NumType.i32])
    ..i32_const(10)
    ..else_()
    ..i32_const(20)
    ..call(hostLog)
    ..i32_const(30)
    ..end()
    ..end();
  builder.exports.export('buildBranch', branchFn.build());

  final coldFnType = builder.types.defineFunction(const <w.ValueType>[], const [
    w.NumType.i32,
  ]);
  final coldFn = builder.functions.define(coldFnType, 'new ColdDialog');
  coldFn.body
    ..i32_const(99)
    ..end();
  builder.exports.export('coldDialog', coldFn.build());

  final module = builder.build();
  final serializer = w.Serializer();
  module.serialize(serializer);
  return serializer.data;
}

void main() {
  group('instrumentWasmBytes & multi-memory invariants', () {
    test(
      'appends __cov at memory index 1 without shifting function indices and '
      'conserves exact pre-probe Code bytes',
      () {
        final rawBytes = _buildMultiMemorySyntheticWasm();
        final result = instrumentWasmBytes(rawBytes);
        final manifest = result.manifest;

        expect(manifest.moduleName, 'skwasm_synthetic');
        expect(manifest.coverageExportName, '__cov');
        expect(manifest.coverageMemoryIndex, 1);
        expect(manifest.coveragePages, 1);
        expect(manifest.instrumentedWasmBytes, greaterThan(rawBytes.length));

        final summedProbeBytes = manifest.probes.fold<int>(
          0,
          (sum, probe) => sum + probe.uninstrumentedBytes,
        );
        expect(summedProbeBytes, manifest.uninstrumentedCodeBytes);

        // Imported function occupies index 0; defined functions stay at 1 & 2.
        final fnIndices = manifest.probes
            .where((p) => p.kind == ProbeKind.functionEntry)
            .map((p) => p.wasmFunctionIndex)
            .toList();
        expect(fnIndices, [1, 2]);

        // Re-deserialize the instrumented binary to verify structural validity.
        final roundTripModule = w.Module.deserialize(
          w.Deserializer(result.wasmBytes),
        );
        expect(roundTripModule.memories.imported, hasLength(1));
        expect(roundTripModule.memories.defined, hasLength(1));
        expect(roundTripModule.functions.imported, hasLength(1));
        expect(roundTripModule.functions.defined, hasLength(2));

        // Refuses accidental double-instrumentation.
        expect(
          () => instrumentWasmBytes(result.wasmBytes),
          throwsA(
            isA<AlreadyInstrumentedException>().having(
              (e) => e.toString(),
              'toString()',
              contains('already exports "__cov"'),
            ),
          ),
        );
      },
    );

    test('functions-only mode emits one probe per defined function', () {
      final rawBytes = _buildMultiMemorySyntheticWasm();
      final result = instrumentWasmBytes(
        rawBytes,
        options: const InstrumentOptions(instrumentBlocks: false),
      );

      expect(result.manifest.probes, hasLength(2));
      expect(
        result.manifest.probes.every((p) => p.kind == ProbeKind.functionEntry),
        isTrue,
      );
      final summed = result.manifest.probes.fold<int>(
        0,
        (sum, p) => sum + p.uninstrumentedBytes,
      );
      expect(summed, result.manifest.uninstrumentedCodeBytes);
    });

    test('ProbeManifest round-trips through JSON and validates version', () {
      final rawBytes = _buildMultiMemorySyntheticWasm();
      final manifest = instrumentWasmBytes(rawBytes).manifest;
      final decoded = ProbeManifest.decodeJson(manifest.encodeJson());

      expect(decoded.moduleName, manifest.moduleName);
      expect(decoded.coverageMemoryIndex, manifest.coverageMemoryIndex);
      expect(decoded.uninstrumentedCodeBytes, manifest.uninstrumentedCodeBytes);
      expect(decoded.probes, hasLength(manifest.probes.length));

      expect(
        () => ProbeManifest.fromJson(const {'version': 999}),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('Unsupported ProbeManifest version'),
          ),
        ),
      );
    });

    test('instrumentWasmFile resolves embedded sourceMappingURL with '
        'query/fragment and ignores authority or root-relative URLs', () {
      final tempDir = Directory.systemTemp.createTempSync('wasm_walk_smap_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      // 1. Embedded relative sourceMappingURL with query + fragment.
      final mapsDir = Directory(p.join(tempDir.path, 'maps'))..createSync();
      File(p.join(mapsDir.path, 'custom.wasm.map')).writeAsStringSync(
        jsonEncode(const {
          'version': 3,
          'sources': <String>['package:app/main.dart'],
          'names': <String>[],
          'mappings': '',
        }),
      );

      final inQueryPath = p.join(tempDir.path, 'with_query.wasm');
      File(inQueryPath).writeAsBytesSync(
        _buildMultiMemorySyntheticWasm(
          sourceMapUrl: Uri.parse('maps/custom.wasm.map?v=42#sha256'),
        ),
      );
      final outQueryPath = p.join(tempDir.path, 'out', 'with_query.wasm');
      final queryResult = instrumentWasmFile(
        inputWasmPath: inQueryPath,
        outputWasmPath: outQueryPath,
      );
      expect(queryResult.sourceMapJson, isNotNull);
      expect(File('$outQueryPath.map').existsSync(), isTrue);

      // 2. Protocol-relative authority URL (`//cdn.example.com/...`) ignored.
      final inCdnPath = p.join(tempDir.path, 'cdn.wasm');
      File(inCdnPath).writeAsBytesSync(
        _buildMultiMemorySyntheticWasm(
          sourceMapUrl: Uri.parse('//cdn.example.com/app.wasm.map'),
        ),
      );
      final outCdnPath = p.join(tempDir.path, 'out_cdn', 'cdn.wasm');
      final cdnResult = instrumentWasmFile(
        inputWasmPath: inCdnPath,
        outputWasmPath: outCdnPath,
      );
      expect(cdnResult.sourceMapJson, isNull);

      // 3. Schemeless root-relative URL (`/maps/...`) ignored.
      final inRootRelPath = p.join(tempDir.path, 'root_rel.wasm');
      File(inRootRelPath).writeAsBytesSync(
        _buildMultiMemorySyntheticWasm(
          sourceMapUrl: Uri.parse('/maps/custom.wasm.map'),
        ),
      );
      final outRootRelPath = p.join(tempDir.path, 'out_root', 'root.wasm');
      final rootRelResult = instrumentWasmFile(
        inputWasmPath: inRootRelPath,
        outputWasmPath: outRootRelPath,
      );
      expect(rootRelResult.sourceMapJson, isNull);
    });
  });

  group('buildCoverageReport & buildDevToolsTreemaps', () {
    test('computes partial branch hits, baseline epoch deltas, and DevTools '
        'treemap JSON bundles', () {
      final tempDir = Directory.systemTemp.createTempSync('wasm_walk_unit_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final manifest = instrumentWasmBytes(
        _buildMultiMemorySyntheticWasm(),
      ).manifest;

      // Epoch 1: hit Widget.buildBranch entry + if_then only.
      final bootBitmap = Uint8List(manifest.probes.length);
      for (final probe in manifest.probes) {
        if (probe.symbolName == 'Widget.buildBranch' &&
            (probe.kind == ProbeKind.functionEntry ||
                probe.kind == ProbeKind.ifThen)) {
          bootBitmap[probe.id] = 1;
        }
      }

      final bootReport = buildCoverageReport(manifest, bootBitmap);
      expect(bootReport.totalFunctions, 2);
      expect(bootReport.hitFunctions, 1);
      expect(bootReport.unhitFunctions, 1);
      expect(
        bootReport.hitCodeBytes + bootReport.unhitCodeBytes,
        bootReport.totalCodeBytes,
      );
      expect(bootReport.newlyHitProbes, 0);

      final widgetSummary = bootReport.functions.firstWhere(
        (f) => f.symbolName == 'Widget.buildBranch',
      );
      expect(widgetSummary.functionHit, isTrue);
      expect(widgetSummary.hitBytes, greaterThan(0));
      expect(widgetSummary.unhitBytes, greaterThan(0));

      // Epoch 2: also hit new ColdDialog.
      final epoch2Bitmap = Uint8List.fromList(bootBitmap);
      final coldProbe = manifest.probes.firstWhere(
        (p) => p.symbolName == 'new ColdDialog',
      );
      epoch2Bitmap[coldProbe.id] = 1;

      final deltaReport = buildCoverageReport(
        manifest,
        epoch2Bitmap,
        baselineBitmap: bootBitmap,
      );
      expect(deltaReport.newlyHitProbes, 1);
      expect(deltaReport.newlyHitCodeBytes, coldProbe.uninstrumentedBytes);
      expect(deltaReport.formatSummary(), contains('Epoch delta: +1'));

      final bundle = buildDevToolsTreemaps(manifest, bootBitmap);
      final outDir = p.join(tempDir.path, 'treemaps');
      bundle.writeToDirectory(outDir);

      for (final fileName in [
        'total_wasm.json',
        'hit_wasm.json',
        'unhit_wasm.json',
      ]) {
        final parsed =
            jsonDecode(File(p.join(outDir, fileName)).readAsStringSync())
                as Map<String, Object?>;
        expect(parsed['k'], 'p');
        expect(parsed['children'], isA<List<Object?>>());
      }
    });

    test('falls back atomically to first mapped inner-block probe when '
        'functionEntry is unmapped', () {
      const manifest = ProbeManifest(
        moduleName: 'unmapped_prologue',
        coverageExportName: '__cov',
        coverageMemoryIndex: 1,
        coveragePages: 1,
        originalWasmBytes: 64,
        instrumentedWasmBytes: 80,
        uninstrumentedCodeBytes: 24,
        probes: [
          ProbeRecord(
            id: 0,
            wasmFunctionIndex: 3,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.functionEntry,
            symbolName: 'MyWidget.build',
            uninstrumentedBytes: 6,
          ),
          ProbeRecord(
            id: 1,
            wasmFunctionIndex: 3,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.ifThen,
            symbolName: 'MyWidget.build',
            fileUri: 'package:app/widget.dart',
            line: 42,
            uninstrumentedBytes: 10,
          ),
          ProbeRecord(
            id: 2,
            wasmFunctionIndex: 3,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.ifElse,
            symbolName: 'MyWidget.build',
            fileUri: 'package:app/other_inlined.dart',
            line: 99,
            column: 15,
            uninstrumentedBytes: 8,
          ),
        ],
      );

      final report = buildCoverageReport(manifest, Uint8List(3));
      final summary = report.functions.single;
      expect(summary.fileUri, 'package:app/widget.dart');
      expect(summary.line, 42);
      // Must take coordinates atomically from probe #1 rather than mixing
      // column 15 from probe #2!
      expect(summary.column, isNull);
    });

    test('resolves enclosing library over inlined org-dartlang-sdk:/// prologue '
        'while preserving true SDK functions that inline user code', () {
      const manifest = ProbeManifest(
        moduleName: 'inlined_attribution',
        coverageExportName: '__cov',
        coverageMemoryIndex: 1,
        coveragePages: 1,
        originalWasmBytes: 128,
        instrumentedWasmBytes: 160,
        uninstrumentedCodeBytes: 40,
        probes: [
          // Function 0: Flutter framework method whose instruction 0 inlined
          // `_isSubtype` from `org-dartlang-sdk:///`.
          ProbeRecord(
            id: 0,
            wasmFunctionIndex: 10,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.functionEntry,
            symbolName: 'State.didUpdateWidget (checked entry)',
            fileUri: 'org-dartlang-sdk:///lib/_internal/wasm/lib/type.dart',
            line: 712,
            sourceSymbolName: '_isSubtype',
            uninstrumentedBytes: 8,
          ),
          ProbeRecord(
            id: 1,
            wasmFunctionIndex: 10,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.continuation,
            symbolName: 'State.didUpdateWidget (checked entry)',
            fileUri: 'package:flutter/src/widgets/framework.dart',
            line: 5401,
            column: 8,
            sourceSymbolName: 'didUpdateWidget',
            uninstrumentedBytes: 12,
          ),
          // Function 1: Genuine SDK `_GrowableList.forEach` that inlined a user
          // closure in a later loop block.
          ProbeRecord(
            id: 2,
            wasmFunctionIndex: 11,
            definedFunctionOrdinal: 1,
            parentFunctionProbeId: 2,
            kind: ProbeKind.functionEntry,
            symbolName: '_GrowableList.forEach',
            fileUri:
                'org-dartlang-sdk:///lib/_internal/wasm/lib/growable_array.dart',
            line: 410,
            sourceSymbolName: 'forEach',
            uninstrumentedBytes: 10,
          ),
          ProbeRecord(
            id: 3,
            wasmFunctionIndex: 11,
            definedFunctionOrdinal: 1,
            parentFunctionProbeId: 2,
            kind: ProbeKind.loopHeader,
            symbolName: '_GrowableList.forEach',
            fileUri: 'package:app/main.dart',
            line: 25,
            sourceSymbolName: '_myItemCallback',
            uninstrumentedBytes: 10,
          ),
        ],
      );

      final report = buildCoverageReport(manifest, Uint8List(4));
      final frameworkFn = report.functions.firstWhere(
        (f) => f.wasmFunctionIndex == 10,
      );
      expect(frameworkFn.fileUri, 'package:flutter/src/widgets/framework.dart');
      expect(frameworkFn.line, 5401);
      expect(frameworkFn.column, 8);

      final sdkFn = report.functions.firstWhere(
        (f) => f.wasmFunctionIndex == 11,
      );
      expect(
        sdkFn.fileUri,
        'org-dartlang-sdk:///lib/_internal/wasm/lib/growable_array.dart',
      );
      expect(sdkFn.line, 410);

      // DevTools instruction-size records keep all blocks of a function under
      // its resolved library URI.
      final rawRecords = buildInstructionSizesJson(manifest, Uint8List(4));
      final stateLibs = rawRecords
          .where((r) => r['c'] == 'State')
          .map((r) => r['l'])
          .toSet();
      expect(stateLibs, {'package:flutter/src/widgets/framework.dart'});
    });

    test('mergeHitBitmaps computes bitwise union across variable-length '
        'snapshots without mutating inputs', () {
      expect(mergeHitBitmaps(const []), isEmpty);

      final a = Uint8List.fromList([1, 0, 0, 2]);
      final single = mergeHitBitmaps([a]);
      expect(single, [1, 0, 0, 2]);
      single[1] = 1;
      expect(a[1], 0);

      final b = Uint8List.fromList([0, 1, 0, 0, 1]);
      expect(mergeHitBitmaps([a, b]), [1, 1, 0, 1, 1]);
    });

    test(
      'inserts continuation probes after conditional branches (br_if, '
      'br_on_null, br_on_non_null, br_on_cast, br_on_cast_fail) so taken '
      'early-exit branches do not mark cold fallthrough blocks as hit',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_br_if_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final builder = w.ModuleBuilder('br_if_early_exit', null);
        final fnType = builder.types.defineFunction(
          const [w.NumType.i32],
          const [w.NumType.i32],
        );
        final fnBuilder = builder.functions.define(
          fnType,
          'ThemeDataTween.lerp',
        );
        final refLocal = fnBuilder.body.addLocal(
          const w.RefType.func(nullable: true),
        );
        final exitLabel = fnBuilder.body.block(const <w.ValueType>[], const [
          w.NumType.i32,
        ]);
        fnBuilder.body
          ..i32_const(42)
          ..local_get(fnBuilder.locals.first)
          ..br_if(exitLabel)
          ..drop()
          ..i32_const(42)
          ..local_get(refLocal)
          ..br_on_null(exitLabel)
          ..drop()
          ..drop()
          ..i32_const(100)
          ..i32_const(200)
          ..i32_add()
          ..end()
          ..end();
        builder.exports.export('lerp', fnBuilder.build());

        final serializer = w.Serializer();
        builder.build().serialize(serializer);
        final rawBytes = serializer.data;

        final result = instrumentWasmBytes(rawBytes);
        final manifest = result.manifest;

        // Probes:
        // 0: functionEntry (up to and including `br_if exitLabel`)
        // 1: continuation after `br_if` (up to and including `br_on_null`)
        // 2: continuation after `br_on_null` (cold `100 + 200` fallthrough)
        expect(manifest.probes.map((p) => p.kind).toList(), [
          ProbeKind.functionEntry,
          ProbeKind.continuation,
          ProbeKind.continuation,
        ]);

        final instPath = p.join(tempDir.path, 'inst.wasm');
        final scriptPath = p.join(tempDir.path, 'run.mjs');
        File(instPath).writeAsBytesSync(result.wasmBytes);
        File(scriptPath).writeAsStringSync('''
import fs from 'node:fs';
const bytes = fs.readFileSync(${jsonEncode(instPath)});
if (!WebAssembly.validate(bytes)) {
  throw new Error('Failed WebAssembly.validate');
}
const { instance } = await WebAssembly.instantiate(bytes, {});
const earlyOut = instance.exports.lerp(1);
const covEarly = Array.from(new Uint8Array(instance.exports.__cov.buffer).slice(0, 3));
const nullOut = instance.exports.lerp(0);
const covNull = Array.from(new Uint8Array(instance.exports.__cov.buffer).slice(0, 3));
console.log(JSON.stringify({ earlyOut, covEarly, nullOut, covNull }));
''');

        final proc = await Process.run('node', [scriptPath]);
        expect(proc.exitCode, 0, reason: '${proc.stdout}\n${proc.stderr}');
        final out =
            jsonDecode((proc.stdout as String).trim()) as Map<String, Object?>;
        expect(out['earlyOut'], 42);
        // When `br_if` is taken (`lerp(1)`), ONLY probe 0 is hit; 1 & 2 stay 0.
        expect(out['covEarly'], [1, 0, 0]);
        // When `lerp(0)` falls through `br_if` and takes `br_on_null`, probes
        // 0 & 1 are hit and probe 2 (`100 + 200`) stays 0.
        expect(out['nullOut'], 42);
        expect(out['covNull'], [1, 1, 0]);
      },
    );
  });
}
