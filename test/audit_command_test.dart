@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';
import 'package:test_process/test_process.dart';

void main() {
  group('audit CLI validation and SSRF', () {
    test('exits 64 on missing URL, bad viewport, or bad timeout', () async {
      final missingUrl = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'audit',
      ]);
      await expectLater(
        missingUrl.stderr,
        emitsThrough(contains('Please specify a target URL')),
      );
      await missingUrl.shouldExit(64);

      final badViewport = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'audit',
        '--viewport',
        'not-a-size',
        'https://example.com/',
      ]);
      await expectLater(
        badViewport.stderr,
        emitsThrough(contains('--viewport must be formatted')),
      );
      await badViewport.shouldExit(64);

      final badTimeout = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'audit',
        '--timeout',
        '0',
        'https://example.com/',
      ]);
      await expectLater(
        badTimeout.stderr,
        emitsThrough(contains('--timeout must be a positive integer')),
      );
      await badTimeout.shouldExit(64);
    });

    test('blocks loopback by default with exit code 1', () async {
      final blocked = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'audit',
        'http://127.0.0.1:1/',
      ]);
      await expectLater(blocked.stderr, emitsThrough(contains('SSRF blocked')));
      await blocked.shouldExit(1);
    });
  });

  group('AuditReport and ReportFormatter', () {
    test('combines Tier 0, resolved wrapper static, and Tier 1 reports', () {
      const wrapperStatic = StaticAuditReport(
        url: 'https://example.com/',
        finalUrl: 'https://example.com/',
        wrapperKind: 'marketing_iframe',
        needsTier1WrapperResolution: true,
        headers: SecurityHeadersSummary(
          detectedPlatform: 'generic',
          crossOriginIsolated: false,
        ),
        findings: <AuditFinding>[
          AuditFinding(
            id: FindingId.wrapperNeedsTier1,
            severity: FindingSeverity.info,
            owner: FindingOwner.app,
            title: 'Marketing wrapper detected',
            detail: 'Page embeds an iframe.',
          ),
        ],
      );
      const resolvedStatic = StaticAuditReport(
        url: 'https://example.com/app/',
        finalUrl: 'https://example.com/app/',
        wrapperKind: 'standalone',
        needsTier1WrapperResolution: false,
        headers: SecurityHeadersSummary(
          detectedPlatform: 'firebase',
          crossOriginIsolated: true,
        ),
        findings: <AuditFinding>[
          AuditFinding(
            id: FindingId.unstrippedWasmNameSection,
            severity: FindingSeverity.warn,
            owner: FindingOwner.app,
            title: 'Unstripped name section',
            detail: 'Name section adds 120 KiB.',
            impactBytes: 120 * 1024,
          ),
        ],
      );
      const probe = ProbeReport(
        url: 'https://example.com/',
        finalUrl: 'https://example.com/app/',
        detectedIframeUrl: 'https://example.com/app/',
        followedIframe: true,
        flutterReady: true,
        viewportWidth: 1440,
        viewportHeight: 900,
        runtime: RuntimeFingerprint(
          hasFlutterView: true,
          hasCanvas: true,
          hasFlutterGlobal: true,
          hasFlutterConfiguration: false,
          renderer: 'skwasm',
          compileTarget: 'dart2wasm',
          hasCanvasKit: false,
          crossOriginIsolated: true,
          isSoftwareRenderer: true,
          webglRenderer: 'SwiftShader',
        ),
        coldBoot: ColdBootMetrics(wireBytes: 2048, requestCount: 3),
        a11y: A11yProbeSummary(),
        findings: <AuditFinding>[
          AuditFinding(
            id: FindingId.probeSilentReparentBlur,
            severity: FindingSeverity.info,
            owner: FindingOwner.platform,
            title: 'Silent reparent blur',
            detail: 'Observed during tab traversal.',
          ),
        ],
      );
      const report = AuditReport(
        url: 'https://example.com/',
        staticReport: wrapperStatic,
        resolvedStaticReport: resolvedStatic,
        probeReport: probe,
      );

      expect(report.hasFailures, isFalse);
      expect(report.hasWarnings, isTrue);
      expect(report.findings, hasLength(3));

      final jsonMap = jsonDecode(
        ReportFormatter.formatAuditJson(report),
      ) as Map<String, Object?>;
      expect(
        jsonMap,
        containsPair('resolved_wrapper_url', 'https://example.com/app/'),
      );
      expect(
        jsonMap,
        containsPair('static_audit', isA<Map<String, Object?>>()),
      );
      expect(
        jsonMap,
        containsPair('resolved_static_audit', isA<Map<String, Object?>>()),
      );
      expect(jsonMap, containsPair('probe_audit', isA<Map<String, Object?>>()));
      final summary = jsonMap['summary']! as Map<String, Object?>;
      expect(summary, containsPair('warn', 1));
      expect(summary, containsPair('info', 2));

      final md = ReportFormatter.formatAuditMarkdown(report);
      expect(md, contains('# Flutter Web Full Audit'));
      expect(md, contains('Resolved Wrapper Target'));
      expect(md, contains('Software WebGL rendering detected'));
      expect(md, contains('[WI-01]'));
      expect(md, contains('[PR-A11Y-06]'));
    });

    test('FindingId codes are unique and round-trip via tryParse', () {
      final codes = <String>{};
      for (final id in FindingId.values) {
        expect(codes.add(id.code), isTrue, reason: 'Duplicate code ${id.code}');
        expect(FindingId.tryParse(id.code), id);
      }
      expect(FindingId.tryParse('UNKNOWN-99'), isNull);
    });

    test(
      'deduplicates HD-01 from combined findings when PR-RT-01 is present',
      () {
        const hd01 = AuditFinding(
          id: FindingId.missingCoopCoep,
          severity: FindingSeverity.warn,
          owner: FindingOwner.platform,
          title: 'Missing COOP/COEP headers for multi-threaded Skwasm',
          detail: 'COOP="missing", COEP="missing".',
        );
        const prRt01 = AuditFinding(
          id: FindingId.probeSkwasmSingleThreaded,
          severity: FindingSeverity.warn,
          owner: FindingOwner.platform,
          title: 'Skwasm running single-threaded (not crossOriginIsolated)',
          detail: 'window.crossOriginIsolated is false.',
        );
        const staticReport = StaticAuditReport(
          url: 'https://example.com/',
          finalUrl: 'https://example.com/',
          wrapperKind: 'standalone',
          needsTier1WrapperResolution: false,
          headers: SecurityHeadersSummary(
            detectedPlatform: 'githubPages',
            crossOriginIsolated: false,
          ),
          findings: <AuditFinding>[hd01],
        );
        const probeWithRt01 = ProbeReport(
          url: 'https://example.com/',
          finalUrl: 'https://example.com/',
          flutterReady: true,
          viewportWidth: 1440,
          viewportHeight: 900,
          runtime: RuntimeFingerprint(
            hasFlutterView: true,
            hasCanvas: true,
            hasFlutterGlobal: true,
            hasFlutterConfiguration: false,
            renderer: 'skwasm',
            compileTarget: 'dart2wasm',
            hasCanvasKit: false,
            crossOriginIsolated: false,
            isSoftwareRenderer: false,
          ),
          coldBoot: ColdBootMetrics(wireBytes: 2048, requestCount: 3),
          a11y: A11yProbeSummary(),
          findings: <AuditFinding>[prRt01],
        );
        const deduped = AuditReport(
          url: 'https://example.com/',
          staticReport: staticReport,
          probeReport: probeWithRt01,
        );
        expect(deduped.findings.map((AuditFinding f) => f.id), <FindingId>[
          FindingId.probeSkwasmSingleThreaded,
        ]);
        expect(
          deduped.staticReport.findings.single.id,
          FindingId.missingCoopCoep,
        );

        const probeWithoutRt01 = ProbeReport(
          url: 'https://example.com/',
          finalUrl: 'https://example.com/',
          flutterReady: true,
          viewportWidth: 1440,
          viewportHeight: 900,
          runtime: RuntimeFingerprint(
            hasFlutterView: true,
            hasCanvas: true,
            hasFlutterGlobal: true,
            hasFlutterConfiguration: false,
            renderer: 'canvaskit',
            compileTarget: 'dart2js',
            hasCanvasKit: true,
            crossOriginIsolated: false,
            isSoftwareRenderer: false,
          ),
          coldBoot: ColdBootMetrics(wireBytes: 2048, requestCount: 3),
          a11y: A11yProbeSummary(),
          findings: <AuditFinding>[],
        );
        const retained = AuditReport(
          url: 'https://example.com/',
          staticReport: staticReport,
          probeReport: probeWithoutRt01,
        );
        expect(retained.findings.map((AuditFinding f) => f.id), <FindingId>[
          FindingId.missingCoopCoep,
        ]);
      },
    );
  });

  group(
    'audit CLI live wrapper follow-through',
    timeout: const Timeout(Duration(seconds: 60)),
    skip: _hasLocalChrome() ? false : 'No local Chrome binary installed',
    () {
      late HttpServer server;

      setUp(() async {
        server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen(_handleMockWrapperRequest);
      });

      tearDown(() async {
        await server.close(force: true);
      });

      test(
        'auto-follows same-origin wrapper iframe across Tier 0 and Tier 1',
        () async {
          final baseUrl = 'http://127.0.0.1:${server.port}/';
          final proc = await TestProcess.start('dart', <String>[
            'run',
            'bin/flutter_web_audit.dart',
            'audit',
            '--allow-private-ips',
            '--no-wasm',
            '--json',
            baseUrl,
          ]);
          final outFuture = proc.stdoutStream().join('\n');
          final errFuture = proc.stderrStream().join('\n');
          final out = await outFuture;
          final err = await errFuture;
          final code = await proc.exitCode;
          expect(code, anyOf(0, 1), reason: 'stderr:\n$err');
          expect(
            out,
            isNotEmpty,
            reason: 'Expected JSON on stdout (exit=$code, stderr:\n$err)',
          );

          final parsed = jsonDecode(out) as Map<String, Object?>;
          final staticAudit = parsed['static_audit']! as Map<String, Object?>;
          expect(
            staticAudit,
            containsPair('needs_tier1_wrapper_resolution', isTrue),
          );
          expect(
            parsed,
            containsPair('resolved_wrapper_url', '${baseUrl}app/'),
          );
          expect(
            parsed,
            containsPair('resolved_static_audit', isA<Map<String, Object?>>()),
          );
          final probeAudit = parsed['probe_audit']! as Map<String, Object?>;
          expect(probeAudit, containsPair('followed_iframe', isTrue));
          expect(probeAudit, containsPair('flutter_ready', isTrue));
        },
      );
    },
  );
}

bool _hasLocalChrome() {
  try {
    resolveChromeBinary();
    return true;
  } on ChromeLaunchException {
    return false;
  }
}

void _handleMockWrapperRequest(HttpRequest req) {
  final path = req.uri.path;
  if (path == '/' || path == '/index.html') {
    req.response
      ..headers.contentType = ContentType.html
      ..headers.set('cache-control', 'no-cache')
      ..write(
        '<!doctype html><html><body> '
        '<canvas class="constellation-dust" width="1400" height="800"></canvas> '
        '<iframe src="/app/" width="100%" height="600"></iframe> '
        '</body></html>',
      )
      ..close();
    return;
  }
  if (path == '/app/' || path == '/app/index.html') {
    req.response
      ..headers.contentType = ContentType.html
      ..headers.set('cache-control', 'no-cache')
      ..write(_mockEmbeddedAppHtml)
      ..close();
    return;
  }
  if (path == '/app/flutter_bootstrap.js') {
    req.response
      ..headers.set('content-type', 'text/javascript')
      ..headers.set('cache-control', 'no-cache')
      ..write(
        'window._flutter = { buildConfig: { "engineRevision": "abc", '
        '"builds": [{ "compileTarget": "dart2js", "renderer": "canvaskit", '
        '"mainJsPath": "main.dart.js" }] } };',
      )
      ..close();
    return;
  }
  if (path == '/app/main.dart.js') {
    req.response
      ..headers.set('content-type', 'text/javascript')
      ..headers.set('cache-control', 'no-cache')
      ..write('console.log("mock main.dart.js");')
      ..close();
    return;
  }
  req.response
    ..statusCode = HttpStatus.notFound
    ..headers.set('cache-control', 'no-store')
    ..close();
}

const String _mockEmbeddedAppHtml = '''
<!doctype html>
<html>
<head><script src="flutter_bootstrap.js"></script></head>
<body>
  <flutter-view>
    <canvas width="300" height="200"></canvas>
    <flt-semantics-placeholder role="button" aria-label="Enable accessibility"></flt-semantics-placeholder>
  </flutter-view>
  <script>
    document.querySelector('flt-semantics-placeholder').addEventListener('click', () => {
      const host = document.createElement('flt-semantics-host');
      host.innerHTML = '<flt-semantics role="heading" aria-label="Embedded">Embedded</flt-semantics>'
        + '<flt-semantics role="list"><flt-semantics role="listitem">A</flt-semantics></flt-semantics>'
        + '<flt-semantics role="table"></flt-semantics>'
        + '<flt-semantics role="button" tabindex="0" aria-label="Run">Run</flt-semantics>';
      document.querySelector('flutter-view').appendChild(host);
    });
  </script>
</body>
</html>
''';
