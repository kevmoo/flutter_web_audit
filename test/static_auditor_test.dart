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
      expect(report.cachingPosture, CachingPosture.optimal);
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
        report.findings.where(
          (AuditFinding f) => f.id == FindingId.publicSourceMaps,
        ),
        isEmpty,
      );

      final jsonText = ReportFormatter.formatJson(report);
      expect(utf8.encode(jsonText).length, lessThan(4096));
      final decoded = jsonDecode(jsonText) as Map<String, Object?>;
      expect(decoded['needs_tier1_wrapper_resolution'], isFalse);
      expect(decoded['caching_posture'], 'optimal');

      final markdown = ReportFormatter.formatMarkdown(report);
      expect(markdown, contains('- **Caching Posture**: `optimal`'));
      expect(markdown, contains('## App-Actionable Wins'));
      expect(markdown, contains('## Platform Rough Edges'));
    });

    test('flags unstripped Custom(name), embedded base64 TTF, reachable '
        'source map, missing COOP/COEP, and heavy fonts', () async {
      final ttfBase64 = 'AAEAAA${'Ab+/' * 1022}==';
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
      final byId = <FindingId, AuditFinding>{
        for (final f in report.findings) f.id: f,
      };
      expect(byId[FindingId.unhashedContent]?.severity, FindingSeverity.info);
      expect(byId[FindingId.missingCoopCoep]?.severity, FindingSeverity.warn);
      expect(
        byId[FindingId.unstrippedWasmNameSection]?.severity,
        FindingSeverity.warn,
      );
      expect(
        byId[FindingId.unstrippedWasmNameSection]?.owner,
        FindingOwner.app,
      );
      expect(
        byId[FindingId.unstrippedWasmNameSection]?.impactBytes,
        greaterThan(0),
      );
      expect(
        byId[FindingId.missingJsStringBuiltins]?.owner,
        FindingOwner.platform,
      );
      expect(byId[FindingId.wasmJsTagExceptions]?.owner, FindingOwner.platform);
      expect(byId[FindingId.embeddedWasmFonts]?.severity, FindingSeverity.warn);
      expect(byId[FindingId.publicSourceMaps]?.severity, FindingSeverity.warn);
      expect(
        byId[FindingId.heavyEagerFontManifest]?.severity,
        FindingSeverity.warn,
      );
      expect(report.fontAudit?.embeddedTtfCount, greaterThan(0));
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.optimizable);

      final strictAuditor = StaticAuditor(
        allowPrivateIps: true,
        strictContentHash: true,
      );
      addTearDown(strictAuditor.close);
      final strictReport = await strictAuditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(strictReport.cachingPosture, CachingPosture.broken);
      expect(
        strictReport.findings.any(
          (AuditFinding f) =>
              f.id == FindingId.unhashedContent &&
              f.severity == FindingSeverity.fail,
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
      expect(report.cachingPosture, isNull);
      expect(report.hasFailures, isFalse);
      expect(
        report.findings.any(
          (AuditFinding f) => f.id == FindingId.wrapperIframeEmbed,
        ),
        isTrue,
      );
      expect(
        report.findings.any(
          (AuditFinding f) => f.id == FindingId.wrapperNeedsTier1,
        ),
        isTrue,
      );
      expect(
        report.findings.any(
          (AuditFinding f) =>
              f.id == FindingId.bootstrapCacheHeader ||
              f.id == FindingId.spaRewritePoisoning,
        ),
        isFalse,
      );
    });

    test('fails with HTTP-01 and needsTier1WrapperResolution=false on 404 '
        'landing URL', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response
            ..statusCode = 404
            ..headers.set('content-type', 'text/html; charset=utf-8')
            ..write('<html><body>Not Found</body></html>');
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit(
        'http://127.0.0.1:${server.port}/missing-page',
      );
      expect(report.hasFailures, isTrue);
      expect(report.needsTier1WrapperResolution, isFalse);
      expect(report.cachingPosture, isNull);
      expect(
        report.findings.any(
          (AuditFinding f) =>
              f.id == FindingId.landingHttpError &&
              f.severity == FindingSeverity.fail,
        ),
        isTrue,
      );
    });

    test('reconciles Brotli-only compression, emits HD-02 under COOP/COEP, '
        'reports true identity decoded_bytes on engine Wasm, and ignores HTML '
        'font fallbacks', () async {
      final rleTable = ('1eA63W95E95G92R95F95O95Rb25C63H95Tc25Ch63H92Sa' * 1773)
          .substring(0, 81551);
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        strippedModuleNameStub: true,
        importedStrings: <String>[rleTable],
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.5f77f974.wasm",
      "jsSupportRuntimePath": "main.dart.db41cfdb.mjs"
    }
  ],
  "fontManifest": "FontManifest.e5f60718.json"
};
_flutter.loader.load({config: {forceSingleThreadedSkwasm: true}});
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: true,
        coopCoep: true,
        exposeSourceMap: false,
        brotliOnly: true,
        serveEngineRuntimes: true,
        htmlFallbackFonts: true,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.findings.where(
          (AuditFinding f) => f.id == FindingId.unstrippedWasmNameSection,
        ),
        isEmpty,
      );
      expect(
        report.findings.where(
          (AuditFinding f) => f.id == FindingId.embeddedWasmBase64Blobs,
        ),
        isEmpty,
      );
      expect(
        report.findings.where(
          (AuditFinding f) => f.id == FindingId.payloadCompression,
        ),
        isEmpty,
      );
      expect(
        report.findings.any(
          (AuditFinding f) => f.id == FindingId.skwasmForcedSingleThreaded,
        ),
        isTrue,
      );
      expect(
        report.findings.any(
          (AuditFinding f) => f.id == FindingId.uncompressedSelfHostedEngine,
        ),
        isTrue,
      );

      final skwasmEntry = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/skwasm.wasm',
      );
      expect(skwasmEntry.decodedBytes, 4096);
      expect(skwasmEntry.brotliWireBytes, 1024);

      final canvaskitEntry = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/canvaskit.wasm',
      );
      expect(canvaskitEntry.decodedBytes, 8192);
      expect(canvaskitEntry.brotliWireBytes, isNull);
      expect(report.fontAudit?.probedFontCount, 0);
      expect(report.fontAudit?.totalWireBytes, 0);
      expect(report.fontAudit?.totalBrotliBytes, 0);
    });

    test('handles gzip-only GitHub Pages host cleanly without SZ-02 or WI-08 '
        'false positives', () async {
      final base36Table = List<String>.generate(
        5000,
        (int i) => '${i.toRadixString(36)},',
      ).join();
      final rleTable = '1eA63W95E95G92R95F95O95Rb25C63H95Tc' * 600;
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        includeJsTagImport: true,
        sourceMappingUrl: 'main.dart.wasm.map',
        importedStrings: <String>[base36Table, rleTable],
      );
      const bootstrap = '''
//# sourceMappingURL=flutter.js.map
_flutter.buildConfig = {
  "engineRevision": "rev123",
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

      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final fontRaw = List<int>.filled(8192, 0x46);
      final fontGzip = gzip.encode(fontRaw);
      final skwasmRaw = List<int>.filled(4096, 0x57);
      final skwasmGzip = gzip.encode(skwasmRaw);

      server.listen(
        (HttpRequest req) => _handleGitHubPagesGzipRequest(
          req,
          bootstrap: bootstrap,
          wasmBytes: wasmBytes,
          fontRaw: fontRaw,
          skwasmRaw: skwasmRaw,
          skwasmGzip: skwasmGzip,
        ),
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.headers.detectedPlatform, HostPlatform.githubPages.name);
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.suboptimal);

      final byId = <FindingId, List<AuditFinding>>{};
      for (final f in report.findings) {
        byId.putIfAbsent(f.id, () => <AuditFinding>[]).add(f);
      }
      expect(byId[FindingId.uncompressedSelfHostedEngine], isNull);
      expect(
        byId[FindingId.unusedLocalCanvasKit]?.single.owner,
        FindingOwner.app,
      );
      expect(byId[FindingId.unusedLocalCanvasKit]?.single.impactBytes, isNull);
      expect(byId[FindingId.largeAppWasmStrings], isNull);
      expect(
        byId[FindingId.engineWasmUnicodeTables]?.single.owner,
        FindingOwner.platform,
      );
      expect(
        byId[FindingId.hostLockedCacheControl]?.single.owner,
        FindingOwner.platform,
      );
      expect(
        byId[FindingId.hostLockedCacheControl]?.single.severity,
        FindingSeverity.warn,
      );
      expect(byId[FindingId.indexCacheHeader], isNull);
      expect(byId[FindingId.bootstrapCacheHeader], isNull);
      expect(byId[FindingId.hashedAssetCacheHeader], isNull);
      expect(byId[FindingId.mutableAssetCacheHeader], isNull);
      expect(
        byId[FindingId.missingCoopCoep]?.single.owner,
        FindingOwner.platform,
      );
      expect(byId[FindingId.missingHtmlLang]?.single.owner, FindingOwner.app);
      expect(
        byId[FindingId.viewportZoomRestriction]?.single.owner,
        FindingOwner.app,
      );
      expect(
        byId[FindingId.missingGstaticPreconnect]?.single.owner,
        FindingOwner.app,
      );
      expect(
        byId[FindingId.defaultTemplateMetadata]?.single.owner,
        FindingOwner.app,
      );
      expect(byId[FindingId.publicSourceMaps]?.length, 1);
      expect(byId[FindingId.publicSourceMaps]?.single.impactBytes, isNull);
      expect(
        byId[FindingId.publicSourceMaps]?.single.title,
        contains('2 files'),
      );
      expect(
        byId[FindingId.publicSourceMaps]?.single.detail,
        contains('main.dart.wasm.map'),
      );
      expect(
        byId[FindingId.publicSourceMaps]?.single.detail,
        contains('flutter.js.map'),
      );
      expect(
        byId[FindingId.unhashedContent]?.single.remediation,
        contains('10-minute'),
      );
      expect(
        byId[FindingId.unusedLocalCanvasKit]?.single.remediation,
        contains('Brotli'),
      );
      expect(
        report.sourceMaps.any(
          (SourceMapProbe s) =>
              s.artifactPath == 'main.dart.wasm' && s.leaksLocalPaths,
        ),
        isTrue,
      );
      expect(report.fontAudit?.wireEncoding, 'gzip');
      expect(report.fontAudit?.totalWireBytes, fontGzip.length);

      final skwasm = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/skwasm.wasm',
      );
      expect(skwasm.gzipWireBytes, skwasmGzip.length);
      expect(skwasm.brotliWireBytes, isNull);

      final jsonSummary = report.toJson()['summary']! as Map<String, Object?>;
      expect(jsonSummary['total_findings'], report.findings.length);
      expect(
        jsonSummary['actionable_findings'],
        (jsonSummary['app_findings']! as int) +
            (jsonSummary['platform_findings']! as int),
      );
    });

    test('keeps GitHub Pages HTTP 404 failures as app fails and handles HTML '
        'comments, data-lang, and unquoted rel', () async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
        ..listen((HttpRequest req) async {
          req.response.headers
            ..set('server', 'GitHub.com')
            ..set('cache-control', 'max-age=600');
          if (req.uri.path == '/' || req.uri.path == '/index.html') {
            req.response.headers.set(
              'content-type',
              'text/html; charset=utf-8',
            );
            req.response.write(
              '<!DOCTYPE html><html data-lang="en"><head> '
              '<!-- <meta name="description" '
              'content="A new Flutter project."> --> '
              '<meta name="viewport" content="width=device-width"> '
              '<link rel=preconnect href=https://www.gstatic.com> '
              '</head><body> '
              '<script src="flutter_bootstrap.js" async></script> '
              '</body></html>',
            );
          } else {
            req.response.headers.removeAll('cache-control');
            req.response.statusCode = 404;
          }
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      final byId = <FindingId, AuditFinding>{
        for (final f in report.findings) f.id: f,
      };
      expect(report.hasFailures, isTrue);
      expect(report.cachingPosture, CachingPosture.broken);
      expect(
        byId[FindingId.hostLockedCacheControl]?.owner,
        FindingOwner.platform,
      );
      expect(
        byId[FindingId.bootstrapCacheHeader]?.severity,
        FindingSeverity.fail,
      );
      expect(byId[FindingId.bootstrapCacheHeader]?.owner, FindingOwner.app);
      expect(byId[FindingId.missingHtmlLang]?.owner, FindingOwner.app);
      expect(byId[FindingId.viewportZoomRestriction], isNull);
      expect(byId[FindingId.defaultTemplateMetadata], isNull);
    });

    test(
      'ignores malformed sourceMappingURL and respects quoted canvasKitBaseUrl',
      () async {
        final wasmBytes = _buildSyntheticWasm(includeJsStringImport: true);
        const bootstrap = '''
//# sourceMappingURL=http://[::1
_flutter.buildConfig = {
  "engineRevision": "rev123",
  "canvasKitBaseUrl": "/canvaskit/",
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
          coopCoep: true,
          exposeSourceMap: false,
          serveEngineRuntimes: true,
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(report.buildConfig?.usesGstaticCanvasKitCdn, isFalse);
        expect(
          report.findings.where(
            (AuditFinding f) =>
                f.id == FindingId.unusedLocalCanvasKit ||
                f.id == FindingId.missingGstaticPreconnect,
          ),
          isEmpty,
        );
      },
    );
  });
}

Future<void> _handleGitHubPagesGzipRequest(
  HttpRequest req, {
  required String bootstrap,
  required Uint8List wasmBytes,
  required List<int> fontRaw,
  required List<int> skwasmRaw,
  required List<int> skwasmGzip,
}) async {
  final path = req.uri.path;
  final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
  req.response.headers
    ..set('server', 'GitHub.com')
    ..set('cache-control', 'max-age=600');
  if (path == '/' || path == '/index.html') {
    req.response.headers.set('content-type', 'text/html; charset=utf-8');
    req.response.write(
      '<!DOCTYPE html><html><head> '
      '<meta name="description" content="A new Flutter project."> '
      '</head><body> '
      '<script src="flutter_bootstrap.js" async></script></body></html>',
    );
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers.set('content-type', 'text/javascript');
    req.response.write(bootstrap);
  } else if (path == '/main.dart.wasm') {
    _writeGzipOnly(req, wasmBytes, 'application/wasm', accept);
  } else if (path == '/main.dart.mjs') {
    _writeGzipOnly(
      req,
      utf8.encode('export const ok = 1; // ${'x' * 2048}'),
      'text/javascript',
      accept,
    );
  } else if (path == '/canvaskit/skwasm.wasm') {
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = skwasmRaw.length;
    } else if (accept.contains('gzip')) {
      req.response.headers.set('content-encoding', 'gzip');
      req.response.add(skwasmGzip);
    } else {
      req.response.add(skwasmRaw);
    }
  } else if (path == '/assets/FontManifest.json') {
    req.response.headers.set('content-type', 'application/json');
    req.response.write(
      jsonEncode(<Map<String, Object>>[
        <String, Object>{
          'family': 'Demo',
          'fonts': <Map<String, String>>[
            <String, String>{'asset': 'fonts/demo.ttf'},
          ],
        },
      ]),
    );
  } else if (path == '/assets/fonts/demo.ttf') {
    _writeGzipOnly(req, fontRaw, 'font/ttf', accept);
  } else if (path == '/main.dart.wasm.map' || path == '/flutter.js.map') {
    final body = utf8.encode(
      path == '/main.dart.wasm.map'
          ? '{"version":3,"sources":["file:///Users/dev/app.dart"]}'
          : '{"version":3,"sources":["flutter.js"]}',
    );
    req.response.headers.set('content-type', 'application/json');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = body.length;
    } else {
      req.response.add(body);
    }
  } else {
    req.response.headers.removeAll('cache-control');
    req.response.statusCode = 404;
  }
  await req.response.close();
}

void _writeGzipOnly(
  HttpRequest req,
  List<int> rawBytes,
  String contentType,
  String accept,
) {
  req.response.headers.set('content-type', contentType);
  if (accept.contains('gzip')) {
    req.response.headers.set('content-encoding', 'gzip');
    req.response.add(gzip.encode(rawBytes));
  } else {
    req.response.add(rawBytes);
  }
}

final class const _FixtureServerConfig({
  required final Uint8List wasmBytes,
  required final String bootstrapJs,
  required final String fontManifestJson,
  required final String wasmPath,
  required final String mjsPath,
  required final String jsPath,
  required final String fontManifestPath,
  required final String assetManifestPath,
  required final String cacheHeader,
  required final bool coopCoep,
  required final bool exposeSourceMap,
  required final bool brotliOnly,
  required final bool serveEngineRuntimes,
  required final bool htmlFallbackFonts,
});

Future<void> _handleFixtureRequest(
  _FixtureServerConfig config,
  HttpRequest req,
) async {
  final path = req.uri.path;
  if (path == '/' || path == '/index.html') {
    if (req.headers.value('if-none-match') == '"idx-v1"') {
      req.response.statusCode = 304;
      await req.response.close();
      return;
    }
    _writeFixtureIndex(req, coopCoep: config.coopCoep);
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers
      ..set('content-type', 'text/javascript')
      ..set('cache-control', 'max-age=0, must-revalidate');
    req.response.write(config.bootstrapJs);
  } else if (path == config.wasmPath) {
    _writeCompressed(
      req,
      config.wasmBytes,
      'application/wasm',
      config.cacheHeader,
      brotliOnly: config.brotliOnly,
    );
  } else if (path == config.mjsPath || path == config.jsPath) {
    _writeCompressed(
      req,
      utf8.encode('export const ok = 1; // ${'x' * 2048}'),
      'text/javascript',
      config.cacheHeader,
      brotliOnly: config.brotliOnly,
    );
  } else if (!_tryWriteFixtureSecondary(config, req, path)) {
    req.response
      ..statusCode = 404
      ..headers.set('cache-control', 'no-cache');
  }
  await req.response.close();
}

void _writeFixtureIndex(HttpRequest req, {required bool coopCoep}) {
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
}

bool _tryWriteFixtureSecondary(
  _FixtureServerConfig config,
  HttpRequest req,
  String path,
) {
  if (config.serveEngineRuntimes && path == '/canvaskit/skwasm.wasm') {
    final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = accept.contains('gzip')
          ? 1500
          : 4096;
      if (accept.contains('gzip')) {
        req.response.headers.set('content-encoding', 'gzip');
      }
    } else {
      req.response.headers.set('content-encoding', 'br');
      req.response.add(Uint8List(1024));
    }
    return true;
  }
  if (config.serveEngineRuntimes && path == '/canvaskit/canvaskit.wasm') {
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = 8192;
    } else {
      req.response.add(Uint8List(8192));
    }
    return true;
  }
  if (path == config.assetManifestPath || path == config.fontManifestPath) {
    req.response.headers
      ..set('content-type', 'application/json')
      ..set('cache-control', config.cacheHeader);
    req.response.write(
      path == config.assetManifestPath
          ? '{"assets":[]}'
          : config.fontManifestJson,
    );
    return true;
  }
  if (path.startsWith('/assets/fonts/font_')) {
    if (config.htmlFallbackFonts) {
      req.response.headers.set('content-type', 'text/html; charset=utf-8');
      req.response.write('<html>SPA fallback</html>');
    } else {
      req.response.headers
        ..set('content-type', 'font/ttf')
        ..set('cache-control', config.cacheHeader);
      req.response.add(Uint8List(2048));
    }
    return true;
  }
  if (config.exposeSourceMap && path.endsWith('.wasm.map')) {
    final mapBody = utf8.encode(
      '{"version":3,"sources":["file:///Users/dev/app/lib/main.dart"]}',
    );
    req.response.headers.set('content-type', 'application/json');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = 8192;
    } else {
      req.response.add(mapBody);
    }
    return true;
  }
  return false;
}

Future<HttpServer> _startFixtureServer({
  required Uint8List wasmBytes,
  required String bootstrapJs,
  required bool hashed,
  required bool coopCoep,
  required bool exposeSourceMap,
  int fontCount = 1,
  bool brotliOnly = false,
  bool serveEngineRuntimes = false,
  bool htmlFallbackFonts = false,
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
  final config = _FixtureServerConfig(
    wasmBytes: wasmBytes,
    bootstrapJs: bootstrapJs,
    fontManifestJson: jsonEncode(fontEntries),
    wasmPath: hashed ? '/main.dart.5f77f974.wasm' : '/main.dart.wasm',
    mjsPath: hashed ? '/main.dart.db41cfdb.mjs' : '/main.dart.mjs',
    jsPath: hashed ? '/main.dart.785ea741.js' : '/main.dart.js',
    fontManifestPath: hashed
        ? '/assets/FontManifest.e5f60718.json'
        : '/assets/FontManifest.json',
    assetManifestPath: hashed
        ? '/assets/AssetManifest.bin.10579154.json'
        : '/assets/AssetManifest.bin.json',
    cacheHeader: hashed
        ? 'public, max-age=31536000, immutable'
        : 'max-age=0, must-revalidate',
    coopCoep: coopCoep,
    exposeSourceMap: exposeSourceMap,
    brotliOnly: brotliOnly,
    serveEngineRuntimes: serveEngineRuntimes,
    htmlFallbackFonts: htmlFallbackFonts,
  );

  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest req) => _handleFixtureRequest(config, req));
  return server;
}

void _writeCompressed(
  HttpRequest req,
  List<int> rawBytes,
  String contentType,
  String cacheControl, {
  bool brotliOnly = false,
}) {
  final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
  req.response.headers
    ..set('content-type', contentType)
    ..set('cache-control', cacheControl)
    ..set('vary', 'Accept-Encoding');
  if (!brotliOnly && accept.contains('gzip')) {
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
  bool strippedModuleNameStub = false,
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

  if (strippedModuleNameStub) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('name'))
      ..add(const <int>[0x00, 0x02, 0x01, 0x4D]);
    _writeSection(out, 0, payload.takeBytes());
  } else if (nameSectionBytes > 0) {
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
