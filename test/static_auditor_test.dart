@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';

void main() {
  group('StaticAuditor', () {
    late HttpServer server;

    tearDown(() async {
      await server.close(force: true);
    });

    test('blocks loopback by default (SSRF protection)', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response.write('<html></html>');
          await req.response.close();
        });

      final auditor = StaticAuditor();
      addTearDown(auditor.close);

      await expectLater(
        auditor.audit('http://127.0.0.1:${server.port}/'),
        throwsA(isA<SsrfBlockedException>()),
      );
    });

    test('audits clean hashed Wasm deployment with COOP/COEP, Brotli sizes, '
        'and compact JSON < 4 KB', () async {
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        sourceMappingUrl: 'main.dart.5f77f974.wasm.map',
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc1234567890",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.5f77f974.wasm",
      "jsSupportRuntimePath": "main.dart.db41cfdb.mjs"
    },
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.785ea741.js"
    }
  ],
  "assetManifest": "AssetManifest.bin.10579154.json",
  "fontManifest": "FontManifest.e5f60718.json",
  "wasmHashes": {"main.dart.5f77f974.wasm": "5f77f974", "main.dart_module1.wasm": "11223344"}
};
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: true,
        coopCoep: true,
        exposeSourceMap: false,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.hasFailures, isFalse);
      expect(report.wrapperKind, 'standalone');
      expect(report.needsTier1WrapperResolution, isFalse);
      expect(report.headers.crossOriginIsolated, isTrue);
      expect(report.buildConfig?.engineRevision, 'abc1234567890');
      expect(report.buildConfig?.usesContentHash, isTrue);
      expect(report.buildConfig?.deferredWasmSplitDetected, isTrue);
      expect(report.wasmInspection?.valid, isTrue);
      expect(report.wasmInspection?.usesJsStringBuiltins, isTrue);
      expect(report.payloadSizes, isNotEmpty);
      expect(report.sourceMaps, hasLength(1));
      expect(report.sourceMaps.single.reachable, isFalse);
      expect(
        report.findings.where((AuditFinding f) => f.id == 'SM-01'),
        isEmpty,
      );

      final jsonText = ReportFormatter.formatJson(report);
      expect(utf8.encode(jsonText).length, lessThan(4096));
      final decoded = jsonDecode(jsonText) as Map<String, Object?>;
      expect(decoded['needs_tier1_wrapper_resolution'], isFalse);

      final markdown = ReportFormatter.formatMarkdown(report);
      expect(markdown, contains('## App-Actionable Wins'));
      expect(markdown, contains('## Platform Rough Edges'));
    });

    test('flags unstripped Custom(name), embedded base64 TTF, reachable '
        'source map, missing COOP/COEP, and heavy fonts', () async {
      final ttfBase64 = 'AAEAAA${'A' * 4100}';
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: false,
        includeJsTagImport: true,
        nameSectionBytes: 512,
        sourceMappingUrl: 'main.dart.wasm.map',
        importedStrings: <String>[ttfBase64],
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "deadbeef",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    }
  ]
};
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: false,
        coopCoep: false,
        exposeSourceMap: true,
        fontCount: 8,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      final byId = <String, AuditFinding>{
        for (final f in report.findings) f.id: f,
      };
      expect(byId['CH-01']?.severity, FindingSeverity.info);
      expect(byId['HD-01']?.severity, FindingSeverity.warn);
      expect(byId['WI-01']?.severity, FindingSeverity.warn);
      expect(byId['WI-01']?.owner, FindingOwner.app);
      expect(byId['WI-01']?.impactBytes, greaterThan(0));
      expect(byId['WI-02']?.owner, FindingOwner.platform);
      expect(byId['WI-03']?.owner, FindingOwner.platform);
      expect(byId['WI-04']?.severity, FindingSeverity.warn);
      expect(byId['SM-01']?.severity, FindingSeverity.warn);
      expect(byId['FN-01']?.severity, FindingSeverity.warn);
      expect(report.fontAudit?.embeddedTtfCount, greaterThan(0));
      expect(report.hasFailures, isFalse);

      final strictAuditor = StaticAuditor(
        allowPrivateIps: true,
        strictContentHash: true,
      );
      addTearDown(strictAuditor.close);
      final strictReport = await strictAuditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(
        strictReport.findings.any(
          (AuditFinding f) =>
              f.id == 'CH-01' && f.severity == FindingSeverity.fail,
        ),
        isTrue,
      );
    });

    test('short-circuits non-standalone SPA/iframe wrapper without false '
        'F-02/F-05 failures', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response.headers.set('content-type', 'text/html; charset=utf-8');
          req.response.write(
            '<!DOCTYPE html><html><body> '
            '<iframe src="https://app.example/embed" inert></iframe> '
            '</body></html>',
          );
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.wrapperKind, 'iframe_embed');
      expect(report.needsTier1WrapperResolution, isTrue);
      expect(report.hasFailures, isFalse);
      expect(report.findings.any((AuditFinding f) => f.id == 'WR-01'), isTrue);
      expect(report.findings.any((AuditFinding f) => f.id == 'WR-03'), isTrue);
      expect(
        report.findings.any(
          (AuditFinding f) => f.id == 'F-02' || f.id == 'F-05',
        ),
        isFalse,
      );
    });
  });
}

Future<HttpServer> _startFixtureServer({
  required Uint8List wasmBytes,
  required String bootstrapJs,
  required bool hashed,
  required bool coopCoep,
  required bool exposeSourceMap,
  int fontCount = 1,
}) async {
  final fontEntries = <Map<String, Object>>[
    for (var i = 0; i < fontCount; i++)
      <String, Object>{
        'family': 'Font$i',
        'fonts': <Map<String, String>>[
          <String, String>{'asset': 'fonts/font_$i.ttf'},
        ],
      },
  ];
  final fontManifestJson = jsonEncode(fontEntries);
  final wasmPath = hashed ? '/main.dart.5f77f974.wasm' : '/main.dart.wasm';
  final mjsPath = hashed ? '/main.dart.db41cfdb.mjs' : '/main.dart.mjs';
  final jsPath = hashed ? '/main.dart.785ea741.js' : '/main.dart.js';
  final fontManifestPath = hashed
      ? '/assets/FontManifest.e5f60718.json'
      : '/assets/FontManifest.json';
  final assetManifestPath = hashed
      ? '/assets/AssetManifest.bin.10579154.json'
      : '/assets/AssetManifest.bin.json';
  final cacheHeader = hashed
      ? 'public, max-age=31536000, immutable'
      : 'max-age=0, must-revalidate';

  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest req) async {
    final path = req.uri.path;
    if (path == '/' || path == '/index.html') {
      if (req.headers.value('if-none-match') == '"idx-v1"') {
        req.response.statusCode = 304;
        await req.response.close();
        return;
      }
      req.response.headers
        ..set('content-type', 'text/html; charset=utf-8')
        ..set('cache-control', 'max-age=0, must-revalidate')
        ..set('etag', '"idx-v1"');
      if (coopCoep) {
        req.response.headers
          ..set('cross-origin-opener-policy', 'same-origin')
          ..set('cross-origin-embedder-policy', 'credentialless');
      }
      req.response.write(
        '<!DOCTYPE html><html><body> '
        '<script src="flutter_bootstrap.js" async></script></body></html>',
      );
    } else if (path == '/flutter_bootstrap.js') {
      req.response.headers
        ..set('content-type', 'text/javascript')
        ..set('cache-control', 'max-age=0, must-revalidate');
      req.response.write(bootstrapJs);
    } else if (path == wasmPath) {
      _writeCompressed(req, wasmBytes, 'application/wasm', cacheHeader);
    } else if (path == mjsPath || path == jsPath) {
      _writeCompressed(
        req,
        utf8.encode('export const ok = 1; // ${'x' * 2048}'),
        'text/javascript',
        cacheHeader,
      );
    } else if (path == assetManifestPath) {
      req.response.headers
        ..set('content-type', 'application/json')
        ..set('cache-control', cacheHeader);
      req.response.write('{"assets":[]}');
    } else if (path == fontManifestPath) {
      req.response.headers
        ..set('content-type', 'application/json')
        ..set('cache-control', cacheHeader);
      req.response.write(fontManifestJson);
    } else if (path.startsWith('/assets/fonts/font_')) {
      req.response.headers
        ..set('content-type', 'font/ttf')
        ..set('cache-control', cacheHeader);
      req.response.add(Uint8List(2048));
    } else if (exposeSourceMap && path.endsWith('.wasm.map')) {
      req.response.headers
        ..set('content-type', 'application/json')
        ..contentLength = 8192;
    } else {
      req.response
        ..statusCode = 404
        ..headers.set('cache-control', 'no-cache');
    }
    await req.response.close();
  });
  return server;
}

void _writeCompressed(
  HttpRequest req,
  List<int> rawBytes,
  String contentType,
  String cacheControl,
) {
  final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
  req.response.headers
    ..set('content-type', contentType)
    ..set('cache-control', cacheControl)
    ..set('vary', 'Accept-Encoding');
  if (accept.contains('gzip')) {
    req.response.headers.set('content-encoding', 'gzip');
    req.response.add(gzip.encode(rawBytes));
  } else if (accept.contains('br')) {
    req.response.headers.set('content-encoding', 'br');
    req.response.add(rawBytes.take(rawBytes.length ~/ 2 + 1).toList());
  } else {
    req.response.add(rawBytes);
  }
}

Uint8List _buildSyntheticWasm({
  required bool includeJsStringImport,
  bool includeJsTagImport = false,
  int nameSectionBytes = 0,
  String? sourceMappingUrl,
  List<String> importedStrings = const <String>[],
}) {
  final out = BytesBuilder()
    ..add(const <int>[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  final imports = BytesBuilder();
  var importCount = 0;
  if (includeJsStringImport) {
    importCount++;
    _writeName(imports, 'wasm:js-string');
    _writeName(imports, 'concat');
    imports
      ..addByte(0x00)
      ..addByte(0x00);
  }
  if (includeJsTagImport) {
    importCount++;
    _writeName(imports, 'env');
    _writeName(imports, 'jsTag');
    imports
      ..addByte(0x04)
      ..addByte(0x00)
      ..addByte(0x00);
  }
  for (final s in importedStrings) {
    importCount++;
    _writeName(imports, '');
    _writeName(imports, s);
    imports
      ..addByte(0x03)
      ..addByte(0x6f)
      ..addByte(0x00);
  }
  if (importCount > 0) {
    final payload = BytesBuilder()
      ..add(_encodeUleb128(importCount))
      ..add(imports.takeBytes());
    _writeSection(out, 2, payload.takeBytes());
  }

  if (nameSectionBytes > 0) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('name'))
      ..add(Uint8List(nameSectionBytes));
    _writeSection(out, 0, payload.takeBytes());
  }

  if (sourceMappingUrl != null) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('sourceMappingURL'))
      ..add(_encodeNameBytes(sourceMappingUrl));
    _writeSection(out, 0, payload.takeBytes());
  }

  return out.takeBytes();
}

void _writeSection(BytesBuilder out, int id, Uint8List payload) {
  out
    ..addByte(id)
    ..add(_encodeUleb128(payload.length))
    ..add(payload);
}

void _writeName(BytesBuilder out, String value) {
  out.add(_encodeNameBytes(value));
}

Uint8List _encodeNameBytes(String value) {
  final encoded = utf8.encode(value);
  return (BytesBuilder()
        ..add(_encodeUleb128(encoded.length))
        ..add(encoded))
      .takeBytes();
}

List<int> _encodeUleb128(int value) {
  final bytes = <int>[];
  var v = value;
  do {
    var byte = v & 0x7f;
    v >>= 7;
    if (v != 0) byte |= 0x80;
    bytes.add(byte);
  } while (v != 0);
  return bytes;
}
