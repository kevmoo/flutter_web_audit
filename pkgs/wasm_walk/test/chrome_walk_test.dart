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
import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:wasm_walk/wasm_walk.dart';

const String _chromeAppSource = r'''
import 'dart:js_interop';
import 'dart:typed_data';

@JS('onChromeAction')
external set _onChromeAction(JSExportedDartFunction fn);

@JS('onChromeColdExport')
external set _onChromeColdExport(JSExportedDartFunction fn);

@JS('bootChecksum')
external set _bootChecksum(int value);

@pragma('wasm:never-inline')
int computeSimdBootBanner(int seed) {
  final list = Float32x4List(4);
  for (var i = 0; i < list.length; i++) {
    final base = (seed + i).toDouble();
    list[i] = Float32x4(base, base * 2, base + 3, base * 4);
  }
  final acc = list[0] + list[1] + list[2] + list[3];
  return (acc.x + acc.y + acc.z + acc.w).round();
}

@pragma('wasm:never-inline')
int runUserInteraction(int clicks) {
  if (clicks > 0) {
    var sum = 0;
    for (var i = 1; i <= clicks; i++) {
      sum += i * 11;
    }
    return sum;
  }
  return -99;
}

@pragma('wasm:never-inline')
int exportNeverClickedReport(int seed) {
  var hash = seed ^ 0x55aa;
  for (var i = 0; i < 8; i++) {
    hash = ((hash * 33) + i) & 0x7fffffff;
  }
  return hash;
}

void main() {
  _onChromeAction = runUserInteraction.toJS;
  _onChromeColdExport = exportNeverClickedReport.toJS;
  _bootChecksum = computeSimdBootBanner(3);
}
''';

/// Minimal valid uninstrumented companion Wasm module (`() -> i32 = 7`),
/// simulating uninstrumented renderer modules like `skwasm.wasm` loaded via
/// `WebAssembly.instantiateStreaming` alongside the instrumented Dart app.
final Uint8List _companionUninstrumentedWasm = Uint8List.fromList([
  0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, //
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x08, 0x01, 0x04, 0x70, 0x69, 0x6E, 0x67, 0x00, 0x00,
  0x0A, 0x06, 0x01, 0x04, 0x00, 0x41, 0x07, 0x0B,
]);

String? _findChromeExecutable() {
  final envChrome = Platform.environment['CHROME_EXECUTABLE'];
  if (envChrome != null && File(envChrome).existsSync()) return envChrome;

  final cftDir = Directory('/tmp/puppeteer_chrome/chrome');
  if (cftDir.existsSync()) {
    for (final entry in cftDir.listSync()) {
      final bin = File(p.join(entry.path, 'chrome-linux64', 'chrome'));
      if (bin.existsSync()) return bin.path;
    }
  }

  for (final candidate in const [
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ]) {
    if (File(candidate).existsSync()) return candidate;
  }
  return null;
}

void main() {
  final chromeBin = _findChromeExecutable();

  group('Real headless Chrome WebAssembly.instantiateStreaming walk', () {
    test(
      'serves COOP/COEP headers, ignores companion Wasm, and captures '
      'multi-epoch cumulative coverage in headless Chrome',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_walk_chr_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final dartBin =
            dartExecutable ??
            (throw StateError('Could not locate the `dart` executable.'));

        final srcPath = p.join(tempDir.path, 'chrome_app.dart');
        File(srcPath).writeAsStringSync(_chromeAppSource);

        final rawDir = Directory(p.join(tempDir.path, 'raw'))..createSync();
        final rawWasmPath = p.join(rawDir.path, 'app.wasm');
        final compileRes = await Process.run(dartBin, [
          'compile',
          'wasm',
          '-O2',
          '--extra-compiler-option=--no-strip-wasm',
          srcPath,
          '-o',
          rawWasmPath,
        ]);
        expect(
          compileRes.exitCode,
          0,
          reason: '${compileRes.stdout}\n${compileRes.stderr}',
        );

        final webDir = Directory(p.join(tempDir.path, 'web'))..createSync();
        File(
          p.join(rawDir.path, 'app.mjs'),
        ).copySync(p.join(webDir.path, 'app.mjs'));
        File(
          p.join(webDir.path, 'companion.wasm'),
        ).writeAsBytesSync(_companionUninstrumentedWasm);

        final instWasmPath = p.join(webDir.path, 'app.wasm');
        final manifestPath = p.join(webDir.path, 'probe_manifest.json');
        instrumentWasmFile(
          inputWasmPath: rawWasmPath,
          outputWasmPath: instWasmPath,
          manifestPath: manifestPath,
        );

        final resultCompleter = Completer<Map<String, Object?>>();
        final reportServer = await HttpServer.bind('127.0.0.1', 0);
        addTearDown(() => reportServer.close(force: true));
        reportServer.listen((request) async {
          final socket = await WebSocketTransformer.upgrade(request);
          socket.listen((raw) {
            if (!resultCompleter.isCompleted) {
              resultCompleter.complete(
                jsonDecode(raw as String) as Map<String, Object?>,
              );
            }
            socket.close();
          });
        });

        File(p.join(webDir.path, 'index.html')).writeAsStringSync('''
<!doctype html>
<html>
<head><meta charset="utf-8"><title>wasm_walk Chrome E2E</title></head>
<body>
<script type="module">
  import { compileStreaming } from './app.mjs';
  const sendReport = (payload) => {
    const ws = new WebSocket('ws://127.0.0.1:${reportServer.port}');
    ws.addEventListener('open', () => ws.send(JSON.stringify(payload)));
  };
  (async () => {
    try {
      const companion = await WebAssembly.instantiateStreaming(
        fetch('./companion.wasm'),
        {},
      );
      const compiledApp = await compileStreaming(fetch('./app.wasm'));
      const app = await compiledApp.instantiate({});
      app.invokeMain();
      const bootSnap = await window.__wasmWalk.snapshot('boot');

      window.__wasmWalk.reset();
      const actionVal = window.onChromeAction(4);
      const interactionSnap = await window.__wasmWalk.snapshot('interaction');

      sendReport({
        ok: true,
        crossOriginIsolated: window.crossOriginIsolated,
        companionPing: companion.instance.exports.ping(),
        trackedModules: window.__wasmWalk.modules.length,
        bootChecksum: window.bootChecksum,
        actionVal,
        bootHits: bootSnap.hitCount,
        interactionHits: interactionSnap.hitCount,
      });
    } catch (err) {
      sendReport({
        ok: false,
        error: String((err && err.stack) || err),
      });
    }
  })();
</script>
</body>
</html>
''');

        final snapDir = Directory(p.join(tempDir.path, 'snaps'))..createSync();
        final server = await WalkServer.start(
          rootDirectory: webDir.path,
          port: 0,
          snapshotDirectory: snapDir.path,
        );
        addTearDown(server.close);

        final userDataDir = Directory(p.join(tempDir.path, 'chrome_profile'))
          ..createSync();
        final stderrBuf = StringBuffer();
        final chrome = await Process.start(
          chromeBin!,
          [
            '--headless=new',
            '--no-sandbox',
            '--disable-gpu',
            '--no-proxy-server',
            '--password-store=basic',
            '--no-first-run',
            '--no-default-browser-check',
            '--user-data-dir=${userDataDir.path}',
            server.url.toString(),
          ],
          environment: {
            ...Platform.environment,
            'GSETTINGS_BACKEND': 'memory',
            'DBUS_SESSION_BUS_ADDRESS': 'disabled:',
          },
        );
        addTearDown(() async {
          chrome.kill();
          await chrome.exitCode;
        });
        unawaited(chrome.stdout.drain<void>());
        chrome.stderr.transform(utf8.decoder).listen(stderrBuf.write);
        unawaited(
          chrome.exitCode.then((code) {
            if (!resultCompleter.isCompleted) {
              resultCompleter.completeError(
                StateError('Chrome exited early ($code):\n$stderrBuf'),
              );
            }
          }),
        );

        final browserSummary = await resultCompleter.future;
        expect(
          browserSummary['ok'],
          isTrue,
          reason: 'Browser error: ${browserSummary['error']}\n$stderrBuf',
        );

        expect(browserSummary['crossOriginIsolated'], isTrue);
        expect(browserSummary['companionPing'], 7);
        expect(browserSummary['trackedModules'], 1);
        expect(browserSummary['bootChecksum'], 156);
        expect(browserSummary['actionVal'], 110);
        expect(browserSummary['bootHits'] as int, greaterThan(0));
        expect(browserSummary['interactionHits'] as int, greaterThan(0));

        // Verify cumulative report across both reset-separated browser epochs!
        final unionOut = StringBuffer();
        final unionErr = StringBuffer();
        expect(
          await runWasmWalkCli(
            [
              'report',
              '-m',
              manifestPath,
              '-s',
              p.join(snapDir.path, 'boot.bin'),
              '-s',
              p.join(snapDir.path, 'interaction.bin'),
              '--json',
            ],
            out: unionOut,
            err: unionErr,
          ),
          0,
          reason: unionErr.toString(),
        );

        final reportJson =
            jsonDecode(unionOut.toString()) as Map<String, Object?>;
        final functions = (reportJson['functions'] as List<Object?>)
            .cast<Map<String, Object?>>();

        final bootFn = functions.firstWhere(
          (f) => (f['symbolName'] as String).contains('computeSimdBootBanner'),
        );
        expect(bootFn['functionHit'], isTrue);

        final actionFn = functions.firstWhere(
          (f) => (f['symbolName'] as String).contains('runUserInteraction'),
        );
        expect(actionFn['functionHit'], isTrue);
        // Untaken negative-clicks fallback remains cold!
        expect(actionFn['unhitBytes'] as int, greaterThan(0));

        final coldFn = functions.firstWhere(
          (f) =>
              (f['symbolName'] as String).contains('exportNeverClickedReport'),
        );
        expect(coldFn['functionHit'], isFalse);
        expect(coldFn['hitBytes'], 0);
      },
      skip: chromeBin == null ? 'No headless Chrome executable found.' : null,
      timeout: const Timeout(Duration(seconds: 45)),
    );
  });
}
