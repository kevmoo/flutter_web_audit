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

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cli_util/cli_util.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:wasm_walk/wasm_walk.dart';

const String _sampleDartAppSource = r'''
import 'dart:js_interop';

@JS('dynamicSeed')
external int get _dynamicSeed;

@JS('triggerDeferredAction')
external set _triggerDeferredAction(JSExportedDartFunction fn);

@pragma('wasm:never-inline')
int usedHotBranch(int x) {
  if (x > 0) {
    var acc = 0;
    for (var i = 0; i < x; i++) {
      acc += i * 3;
    }
    return acc;
  } else {
    var fallback = -x * 17;
    for (var j = 0; j < 5; j++) {
      fallback = (fallback ^ (j + 13)) + 41;
    }
    return fallback;
  }
}

@pragma('wasm:never-inline')
int deferredAction(int seed) {
  var total = seed + 7;
  for (var i = 1; i <= 6; i++) {
    total = (total * 5) ^ i;
  }
  return total;
}

void main() {
  _triggerDeferredAction = deferredAction.toJS;
  final result = usedHotBranch(_dynamicSeed);
  if (result < 0) {
    print('unreachable: $result');
  }
}
''';

void main() {
  group('CLI error handling & WalkServer HTTP contract', () {
    test(
      'returns prescriptive POSIX exit codes for usage and missing files',
      () async {
        final out = StringBuffer();
        final err = StringBuffer();

        expect(await runWasmWalkCli(['--help'], out: out, err: err), 0);
        expect(out.toString(), contains('Available commands:'));

        err.clear();
        expect(
          await runWasmWalkCli(['--unknown-flag'], out: out, err: err),
          64,
        );
        expect(err.toString(), contains('Could not find an option'));

        err.clear();
        expect(
          await runWasmWalkCli(
            [
              'instrument',
              '--input',
              '/nonexistent/missing.wasm',
              '-o',
              'out.wasm',
            ],
            out: out,
            err: err,
          ),
          66,
        );
        expect(err.toString(), contains('File error'));

        err.clear();
        expect(
          await runWasmWalkCli(
            ['report', '--manifest', 'probe_manifest.json'],
            out: out,
            err: err,
          ),
          64,
        );
        expect(err.toString(), contains('Option snapshot is mandatory'));
      },
    );

    test(
      'WalkServer injects bootstrap.js, sets COOP/COEP headers, and persists '
      'sanitized epoch snapshots',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_srv_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final webDir = Directory(p.join(tempDir.path, 'web'))..createSync();
        final snapDir = Directory(p.join(tempDir.path, 'snaps'))..createSync();
        File(p.join(webDir.path, 'index.html')).writeAsStringSync(
          '<!doctype html><html><head><title>App</title></head> '
          '<body>Hello</body></html>',
        );

        final stopCompleter = Completer<void>();
        final cliOut = StringBuffer();
        final serveFuture = runWasmWalkCli(
          [
            'serve',
            '--dir',
            webDir.path,
            '--port',
            '0',
            '--snapshot-dir',
            snapDir.path,
          ],
          out: cliOut,
          serveStopSignal: stopCompleter.future,
        );
        addTearDown(() async {
          if (!stopCompleter.isCompleted) stopCompleter.complete();
          await serveFuture;
        });

        final server = await WalkServer.start(
          rootDirectory: webDir.path,
          port: 0,
          snapshotDirectory: snapDir.path,
        );
        addTearDown(server.close);

        final htmlResp = await http.get(server.url);
        expect(htmlResp.statusCode, 200);
        expect(htmlResp.headers['cross-origin-opener-policy'], 'same-origin');
        expect(
          htmlResp.headers['cross-origin-embedder-policy'],
          'require-corp',
        );
        expect(
          htmlResp.body,
          contains('<head><script src="/__wasm_walk/bootstrap.js"></script>'),
        );

        // Rejects path-traversal snapshot labels.
        final badResp = await http.post(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': '../escape'},
          ),
          body: Uint8List.fromList([1, 0, 1]),
        );
        expect(badResp.statusCode, 400);

        // Persists valid snapshot in memory and on disk.
        final payload = Uint8List.fromList([1, 0, 1, 1, 0]);
        final postResp = await http.post(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': 'boot_epoch'},
          ),
          body: payload,
        );
        expect(postResp.statusCode, 200);
        expect(
          File(p.join(snapDir.path, 'boot_epoch.bin')).readAsBytesSync(),
          payload,
        );

        final listResp = await http.get(
          server.url.replace(path: '/__wasm_walk/snapshots'),
        );
        final listJson = jsonDecode(listResp.body) as Map<String, Object?>;
        expect(listJson['snapshots'], [
          {'label': 'boot_epoch', 'bytes': 5, 'hitProbes': 3},
        ]);

        final rawSnapResp = await http.get(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': 'boot_epoch'},
          ),
        );
        expect(rawSnapResp.statusCode, 200);
        expect(rawSnapResp.bodyBytes, payload);

        stopCompleter.complete();
        expect(await serveFuture, 0);
      },
    );

    test(
      'WalkServer GET /__wasm_walk/snapshot honors ?module=<index> key parity '
      'with POST',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_mod_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final webDir = Directory(p.join(tempDir.path, 'web'))..createSync();
        File(p.join(webDir.path, 'index.html')).writeAsStringSync('<html/>');

        final server = await WalkServer.start(
          rootDirectory: webDir.path,
          port: 0,
        );
        addTearDown(server.close);

        final modPayload = Uint8List.fromList([0, 1, 1, 0]);
        final postResp = await http.post(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': 'boot_epoch', 'module': '2'},
          ),
          body: modPayload,
        );
        expect(postResp.statusCode, 200);

        final getModResp = await http.get(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': 'boot_epoch', 'module': '2'},
          ),
        );
        expect(getModResp.statusCode, 200);
        expect(getModResp.bodyBytes, modPayload);

        final missingModResp = await http.get(
          server.url.replace(
            path: '/__wasm_walk/snapshot',
            queryParameters: {'label': 'boot_epoch', 'module': '99'},
          ),
        );
        expect(missingModResp.statusCode, 404);
      },
    );

    test(
      'WalkServer.url brackets IPv6 host literals when bound to ::1',
      () async {
        ServerSocket? probe;
        try {
          probe = await ServerSocket.bind(InternetAddress.loopbackIPv6, 0);
        } on SocketException {
          return;
        } finally {
          await probe?.close();
        }

        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_ipv6_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final webDir = Directory(p.join(tempDir.path, 'web'))..createSync();
        File(
          p.join(webDir.path, 'index.html'),
        ).writeAsStringSync('<html><head></head><body>IPv6</body></html>');

        final server = await WalkServer.start(
          rootDirectory: webDir.path,
          host: '::1',
          port: 0,
        );
        addTearDown(server.close);

        expect(server.url.toString(), startsWith('http://[::1]:'));
        expect(server.url.path, '/');

        final resp = await http.get(server.url);
        expect(resp.statusCode, 200);
        expect(resp.body, contains('IPv6'));
      },
    );
  });

  group('End-to-end dart2wasm + Node.js two-epoch walk', () {
    test(
      'instruments real dart2wasm WasmGC output, executes two epochs with '
      'in-place __cov reset, and isolates cold branches and functions',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_e2e_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final dartBin =
            dartExecutable ??
            (throw StateError('Could not locate the `dart` executable.'));

        final srcPath = p.join(tempDir.path, 'sample_app.dart');
        File(srcPath).writeAsStringSync(_sampleDartAppSource);

        final rawDir = Directory(p.join(tempDir.path, 'raw'))..createSync();
        final rawWasmPath = p.join(rawDir.path, 'sample.wasm');
        final compileResult = await Process.run(dartBin, [
          'compile',
          'wasm',
          '-O2',
          '--extra-compiler-option=--no-strip-wasm',
          srcPath,
          '-o',
          rawWasmPath,
        ]);
        expect(
          compileResult.exitCode,
          0,
          reason:
              'dart compile wasm failed:\n${compileResult.stdout}\n'
              '${compileResult.stderr}',
        );

        final walkDir = Directory(p.join(tempDir.path, 'walk'))..createSync();
        File(
          p.join(rawDir.path, 'sample.mjs'),
        ).copySync(p.join(walkDir.path, 'sample.mjs'));

        final instWasmPath = p.join(walkDir.path, 'sample.wasm');
        final manifestPath = p.join(walkDir.path, 'probe_manifest.json');
        final cliOut = StringBuffer();
        final cliErr = StringBuffer();
        final instExit = await runWasmWalkCli(
          [
            'instrument',
            '--input',
            rawWasmPath,
            '--output',
            instWasmPath,
            '--manifest',
            manifestPath,
          ],
          out: cliOut,
          err: cliErr,
        );
        expect(instExit, 0, reason: cliErr.toString());
        expect(File('$instWasmPath.map').existsSync(), isTrue);

        final snapDir = Directory(p.join(tempDir.path, 'snapshots'))
          ..createSync();
        final server = await WalkServer.start(
          rootDirectory: walkDir.path,
          port: 0,
          snapshotDirectory: snapDir.path,
        );
        addTearDown(server.close);

        final origin = server.url.origin;
        final mjsFileUrl = Uri.file(p.join(walkDir.path, 'sample.mjs'));
        final driverPath = p.join(tempDir.path, 'driver.mjs');
        File(driverPath).writeAsStringSync('''
import fs from 'node:fs';
import { compile } from ${jsonEncode(mjsFileUrl.toString())};

globalThis.dynamicSeed = 8;
globalThis.__wasmWalkOrigin = ${jsonEncode(origin)};
const bootstrapResp = await fetch(${jsonEncode('$origin/__wasm_walk/bootstrap.js')});
const bootstrapCode = await bootstrapResp.text();
(0, eval)(bootstrapCode);

const wasmBytes = fs.readFileSync(${jsonEncode(instWasmPath)});
const compiledApp = await compile(wasmBytes);
const app = await compiledApp.instantiate({});

// Epoch 1: boot + main()
app.invokeMain();
const bootSnap = await globalThis.__wasmWalk.snapshot('boot');

// Epoch 2: reset in-place, then invoke previously cold JS-registered callback
globalThis.__wasmWalk.reset();
const out = globalThis.triggerDeferredAction(10);
if (typeof out !== 'number') {
  throw new Error('Unexpected deferredAction result: ' + out);
}
const actionSnap = await globalThis.__wasmWalk.snapshot('action');
console.log(JSON.stringify({ bootSnap, actionSnap }));
''');

        final nodeResult = await Process.run('node', [driverPath]);
        expect(
          nodeResult.exitCode,
          0,
          reason:
              'Node execution failed:\n${nodeResult.stdout}\n'
              '${nodeResult.stderr}',
        );

        final bootBinPath = p.join(snapDir.path, 'boot.bin');
        final actionBinPath = p.join(snapDir.path, 'action.bin');
        expect(File(bootBinPath).existsSync(), isTrue);
        expect(File(actionBinPath).existsSync(), isTrue);

        final treemapDir = p.join(tempDir.path, 'treemaps');
        final bootReportOut = StringBuffer();
        expect(
          await runWasmWalkCli(
            [
              'report',
              '--manifest',
              manifestPath,
              '--snapshot',
              bootBinPath,
              '--out-dir',
              treemapDir,
              '--json',
            ],
            out: bootReportOut,
            err: cliErr,
          ),
          0,
          reason: cliErr.toString(),
        );

        final bootJson =
            jsonDecode(bootReportOut.toString()) as Map<String, Object?>;
        final bootFunctions = (bootJson['functions'] as List<Object?>)
            .cast<Map<String, Object?>>();

        final hotFnBoot = bootFunctions.firstWhere(
          (f) => (f['symbolName'] as String).contains('usedHotBranch'),
        );
        expect(hotFnBoot['functionHit'], isTrue);
        expect(hotFnBoot['hitBytes'] as int, greaterThan(0));
        // Untaken `else` branch inside `usedHotBranch` stays cold!
        expect(hotFnBoot['unhitBytes'] as int, greaterThan(0));

        final deferredBoot = bootFunctions.firstWhere(
          (f) => (f['symbolName'] as String).contains('deferredAction'),
        );
        expect(deferredBoot['functionHit'], isFalse);
        expect(deferredBoot['hitBytes'], 0);
        expect(deferredBoot['unhitBytes'], deferredBoot['totalBytes']);

        // Verify Epoch 2 report after in-place __cov reset + baseline diff.
        final actionReportOut = StringBuffer();
        expect(
          await runWasmWalkCli(
            [
              'report',
              '--manifest',
              manifestPath,
              '--snapshot',
              actionBinPath,
              '--baseline',
              bootBinPath,
              '--json',
            ],
            out: actionReportOut,
            err: cliErr,
          ),
          0,
          reason: cliErr.toString(),
        );

        final actionJson =
            jsonDecode(actionReportOut.toString()) as Map<String, Object?>;
        expect(actionJson['newlyHitProbes'] as int, greaterThan(0));

        final actionFunctions = (actionJson['functions'] as List<Object?>)
            .cast<Map<String, Object?>>();
        // Verify in-place __cov reset cleared Epoch 1 hits before Epoch 2.
        final hotFnAction = actionFunctions.firstWhere(
          (f) => (f['symbolName'] as String).contains('usedHotBranch'),
        );
        expect(hotFnAction['functionHit'], isFalse);
        expect(hotFnAction['hitBytes'], 0);

        final deferredActionSummary = actionFunctions.firstWhere(
          (f) => (f['symbolName'] as String).contains('deferredAction'),
        );
        expect(deferredActionSummary['functionHit'], isTrue);
        expect(deferredActionSummary['newlyHitBytes'] as int, greaterThan(0));

        // Verify repeatable --snapshot union combines reset-separated epochs.
        final unionReportOut = StringBuffer();
        expect(
          await runWasmWalkCli(
            [
              'report',
              '--manifest',
              manifestPath,
              '-s',
              bootBinPath,
              '-s',
              actionBinPath,
              '--json',
            ],
            out: unionReportOut,
            err: cliErr,
          ),
          0,
          reason: cliErr.toString(),
        );
        final unionJson =
            jsonDecode(unionReportOut.toString()) as Map<String, Object?>;
        final unionFunctions = (unionJson['functions'] as List<Object?>)
            .cast<Map<String, Object?>>();
        expect(
          unionFunctions.firstWhere(
            (f) => (f['symbolName'] as String).contains('usedHotBranch'),
          )['functionHit'],
          isTrue,
        );
        expect(
          unionFunctions.firstWhere(
            (f) => (f['symbolName'] as String).contains('deferredAction'),
          )['functionHit'],
          isTrue,
        );

        // Verify stripped Wasm (default production build without `name` custom
        // section) still recovers function names from `.wasm.map`!
        final strippedRawBytes = _stripCustomSection(
          File(rawWasmPath).readAsBytesSync(),
          'name',
        );
        final strippedWasmPath = p.join(rawDir.path, 'stripped.wasm');
        File(strippedWasmPath).writeAsBytesSync(strippedRawBytes);
        File('$rawWasmPath.map').copySync('$strippedWasmPath.map');

        final strippedInst = instrumentWasmFile(
          inputWasmPath: strippedWasmPath,
          outputWasmPath: p.join(walkDir.path, 'stripped_inst.wasm'),
          manifestPath: p.join(walkDir.path, 'stripped_manifest.json'),
        );
        final strippedSymbols = strippedInst.manifest.probes
            .where((pr) => pr.kind == ProbeKind.functionEntry)
            .map((pr) => pr.symbolName)
            .toList();
        expect(
          strippedSymbols.any(
            (s) =>
                s.startsWith('usedHotBranch (wasm-function[') ||
                s.contains('usedHotBranch'),
          ),
          isTrue,
          reason: 'Expected stripped Wasm to recover symbol from .wasm.map',
        );

        // Verify DevTools App Size treemap outputs exist and parse cleanly.
        for (final name in [
          'total_wasm.json',
          'hit_wasm.json',
          'unhit_wasm.json',
        ]) {
          final tree =
              jsonDecode(File(p.join(treemapDir, name)).readAsStringSync())
                  as Map<String, Object?>;
          expect(tree['k'], 'p');
        }
      },
      timeout: const Timeout(Duration(seconds: 45)),
    );
  });
}

/// Removes custom sections matching [targetName] from raw [wasmBytes] to
/// simulate `flutter build web --wasm --source-maps` without `--no-strip-wasm`.
Uint8List _stripCustomSection(Uint8List wasmBytes, String targetName) {
  final out = BytesBuilder(copy: false)..add(wasmBytes.sublist(0, 8));
  var offset = 8;
  while (offset < wasmBytes.length) {
    final sectionStart = offset;
    final id = wasmBytes[offset++];
    final (size, afterSize) = _readUleb128(wasmBytes, offset);
    offset = afterSize;
    final payloadEnd = offset + size;
    if (id == 0) {
      final (nameLen, afterNameLen) = _readUleb128(wasmBytes, offset);
      final name = utf8.decode(
        wasmBytes.sublist(afterNameLen, afterNameLen + nameLen),
      );
      if (name == targetName) {
        offset = payloadEnd;
        continue;
      }
    }
    out.add(wasmBytes.sublist(sectionStart, payloadEnd));
    offset = payloadEnd;
  }
  return out.takeBytes();
}

(int value, int nextOffset) _readUleb128(Uint8List bytes, int start) {
  var result = 0;
  var shift = 0;
  var offset = start;
  while (true) {
    final byte = bytes[offset++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) == 0) return (result, offset);
    shift += 7;
  }
}
