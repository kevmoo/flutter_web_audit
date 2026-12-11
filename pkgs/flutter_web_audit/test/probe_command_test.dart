@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';
import 'package:test_process/test_process.dart';

void main() {
  group('probe CLI validation and SSRF', () {
    test('exits 64 on missing URL, bad viewport, or bad timeout', () async {
      final missingUrl = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'probe',
      ]);
      await expectLater(
        missingUrl.stderr,
        emitsThrough(contains('Please specify a target URL')),
      );
      await missingUrl.shouldExit(64);

      final badViewport = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'probe',
        '--viewport',
        '0x900',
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
        'probe',
        '--timeout',
        '-5',
        'https://example.com/',
      ]);
      await expectLater(
        badTimeout.stderr,
        emitsThrough(contains('--timeout must be a positive integer')),
      );
      await badTimeout.shouldExit(64);
    });

    test('blocks loopback by default before launching Chrome', () async {
      final blocked = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'probe',
        'http://127.0.0.1:1/',
      ]);
      await expectLater(blocked.stderr, emitsThrough(contains('SSRF blocked')));
      await blocked.shouldExit(1);
    });

    test('exits 1 when explicit --chrome-binary does not exist', () async {
      final badBin = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'probe',
        '--allow-private-ips',
        '--chrome-binary',
        '/nonexistent/flutter_web_audit_chrome',
        'http://127.0.0.1:1/',
      ]);
      await expectLater(
        badBin.stderr,
        emitsThrough(contains('Configured Chrome binary does not exist')),
      );
      await badBin.shouldExit(1);
    });
  });

  group('ReportFormatter probe formatting', () {
    test('formats ProbeReport JSON and owner-split Markdown', () {
      const report = ProbeReport(
        url: 'https://example.com/',
        finalUrl: 'https://example.com/',
        flutterReady: true,
        viewportWidth: 1440,
        viewportHeight: 900,
        runtime: RuntimeFingerprint(
          hasFlutterView: true,
          hasCanvas: true,
          hasFlutterGlobal: true,
          hasFlutterConfiguration: true,
          renderer: 'skwasm',
          compileTarget: 'dart2wasm',
          hasCanvasKit: false,
          crossOriginIsolated: true,
          webglRenderer: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))',
          isSoftwareRenderer: true,
          skwasmLinearHeapBytes: 8 * 1024 * 1024,
        ),
        coldBoot: ColdBootMetrics(
          wireBytes: 512 * 1024,
          requestCount: 12,
          flutterViewMountMs: 320,
          canvasMountMs: 410,
          firstPostBootRafMs: 450,
          jsHeapUsedBytes: 12 * 1024 * 1024,
          skwasmLinearHeapBytes: 8 * 1024 * 1024,
          longTaskCount: 2,
          totalLongTaskMs: 140,
          maxLongTaskMs: 80,
        ),
        warmReload: WarmReloadMetrics(
          coldWireBytes: 512 * 1024,
          warmWireBytes: 8 * 1024,
          requestCount: 12,
          fromDiskCacheCount: 10,
          revalidated304Count: 2,
          uncachedNetworkCount: 0,
          flutterViewMountMs: 120,
          firstPostBootRafMs: 160,
        ),
        a11y: A11yProbeSummary(
          semanticsPlaceholderFound: true,
          semanticsActivated: true,
          domSemanticsNodeCount: 18,
          axTreeNodeCount: 25,
          axNonIgnoredNodeCount: 20,
          focusableCount: 4,
          focusContrastSamples: <FocusContrastSample>[
            FocusContrastSample(
              tag: 'flt-semantics',
              role: 'button',
              ariaLabel: 'Submit',
              contrastRatio: 4.5,
              changedPixelCount: 120,
            ),
          ],
        ),
        findings: <AuditFinding>[
          AuditFinding(
            id: FindingId.probeStutteredA11yLabels,
            severity: FindingSeverity.warn,
            owner: FindingOwner.app,
            title: 'Stuttered label',
            detail: 'Duplicate aria-label text detected.',
          ),
          AuditFinding(
            id: FindingId.probeSoftwareWebGl,
            severity: FindingSeverity.info,
            owner: FindingOwner.platform,
            title: 'Software renderer long tasks downgraded',
            detail: 'Headless Chrome used SwiftShader.',
          ),
        ],
      );

      final jsonMap = jsonDecode(
        ReportFormatter.formatProbeJson(report),
      ) as Map<String, Object?>;
      expect(jsonMap, containsPair('flutter_ready', isTrue));
      expect(jsonMap, containsPair('warm_reload', isA<Map<String, Object?>>()));

      final md = ReportFormatter.formatProbeMarkdown(report);
      expect(md, contains('# Flutter Web Runtime Probe'));
      expect(md, contains('Software WebGL rendering detected'));
      expect(md, contains('## Cold Boot Metrics'));
      expect(md, contains('## Warm Reload Comparison'));
      expect(md, contains('## Accessibility & Keyboard Audit'));
      expect(md, contains('**Focus Contrast (WCAG 1.4.11)**: 1/1'));
      expect(md, contains('## App-Actionable Wins'));
      expect(md, contains('## Platform Rough Edges'));
      expect(md, contains('[PR-A11Y-02]'));
      expect(md, contains('[PR-BOOT-03]'));
    });
  });

  group(
    'probe CLI live Chrome',
    timeout: const Timeout(Duration(seconds: 60)),
    skip: _hasLocalChrome() ? false : 'No local Chrome binary installed',
    () {
      late HttpServer server;

      setUp(() async {
        server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen((HttpRequest req) {
            req.response
              ..headers.contentType = ContentType.html
              ..headers.set('cache-control', 'no-cache')
              ..write(_mockFlutterPageHtml)
              ..close();
          });
      });

      tearDown(() async {
        await server.close(force: true);
      });

      test('emits valid JSON and Markdown against local mock page', () async {
        final url = 'http://127.0.0.1:${server.port}/';
        final jsonProc = await TestProcess.start('dart', <String>[
          'run',
          'bin/flutter_web_audit.dart',
          'probe',
          '--allow-private-ips',
          '--json',
          '--viewport',
          '1280x720',
          url,
        ]);
        final jsonOut = await jsonProc.stdoutStream().join('\n');
        await jsonProc.shouldExit(0);
        final parsed = jsonDecode(jsonOut) as Map<String, Object?>;
        expect(parsed, containsPair('flutter_ready', isTrue));
        expect(
          parsed,
          containsPair('viewport', <String, int>{'width': 1280, 'height': 720}),
        );
        expect(parsed, containsPair('summary', isA<Map<String, Object?>>()));

        final mdProc = await TestProcess.start('dart', <String>[
          'run',
          'bin/flutter_web_audit.dart',
          'probe',
          '--allow-private-ips',
          url,
        ]);
        final mdOut = await mdProc.stdoutStream().join('\n');
        await mdProc.shouldExit(0);
        expect(mdOut, contains('# Flutter Web Runtime Probe'));
        expect(mdOut, contains('## App-Actionable Wins'));
        expect(mdOut, contains('## Platform Rough Edges'));
      });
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

const String _mockFlutterPageHtml = '''
<!doctype html>
<html>
<head><title>Mock Flutter</title></head>
<body>
  <flutter-view>
    <canvas width="300" height="200"></canvas>
    <flt-semantics-placeholder role="button" aria-label="Enable accessibility"></flt-semantics-placeholder>
  </flutter-view>
  <script>
    window._flutter = { buildConfig: { builds: [{ compileTarget: 'dart2wasm', renderer: 'skwasm' }] } };
    document.querySelector('flt-semantics-placeholder').addEventListener('click', () => {
      const host = document.createElement('flt-semantics-host');
      host.innerHTML = '<flt-semantics role="heading" aria-label="Home">Home</flt-semantics>'
        + '<flt-semantics role="list"><flt-semantics role="listitem">One</flt-semantics></flt-semantics>'
        + '<flt-semantics role="table"></flt-semantics>'
        + '<flt-semantics role="button" tabindex="0" aria-label="Go">Go</flt-semantics>'
        + '<flt-semantics role="button" tabindex="0" aria-label="Next">Next</flt-semantics>';
      document.querySelector('flutter-view').appendChild(host);
    });
  </script>
</body>
</html>
''';
