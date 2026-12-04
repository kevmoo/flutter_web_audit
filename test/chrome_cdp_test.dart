import 'dart:io';

import 'package:flutter_web_audit/src/chrome_cdp.dart';
import 'package:test/test.dart';

void main() {
  group('resolveChromeBinary', () {
    test('prefers explicitPath when it exists', () {
      final resolved = resolveChromeBinary(
        explicitPath: '/custom/chrome',
        environment: const <String, String>{'CHROME_EXECUTABLE': '/env/chrome'},
        fileExists: (String path) =>
            path == '/custom/chrome' || path == '/env/chrome',
        listSubdirectories: (_) => const <String>[],
      );
      expect(resolved, '/custom/chrome');
    });

    test('throws ChromeLaunchException when explicitPath does not exist', () {
      expect(
        () => resolveChromeBinary(
          explicitPath: '/missing/chrome',
          environment: const <String, String>{},
          fileExists: (_) => false,
          listSubdirectories: (_) => const <String>[],
        ),
        throwsA(isA<ChromeLaunchException>()),
      );
    });

    test('checks envVars in order before caches and system paths', () {
      final resolved = resolveChromeBinary(
        envVars: const <String>['CUSTOM_CHROME', 'CHROME_EXECUTABLE'],
        environment: const <String, String>{
          'CUSTOM_CHROME': '/missing/first',
          'CHROME_EXECUTABLE': '/env/second',
        },
        fileExists: (String path) =>
            path == '/env/second' || path == '/usr/bin/google-chrome',
        listSubdirectories: (_) => const <String>[],
      );
      expect(resolved, '/env/second');
    });

    test('picks newest Puppeteer Chrome for Testing build', () {
      final existing = <String>{
        '/home/dev/.cache/puppeteer/chrome/linux-152.0.0/chrome-linux64/chrome',
        '/home/dev/.cache/puppeteer/chrome/linux-155.0.0/chrome-linux64/chrome',
        '/usr/bin/google-chrome',
      };
      final resolved = resolveChromeBinary(
        environment: const <String, String>{'HOME': '/home/dev'},
        fileExists: existing.contains,
        listSubdirectories: (String dir) {
          if (dir == '/home/dev/.cache/puppeteer/chrome') {
            return <String>[
              '/home/dev/.cache/puppeteer/chrome/linux-152.0.0',
              '/home/dev/.cache/puppeteer/chrome/linux-155.0.0',
            ];
          }
          return const <String>[];
        },
      );
      expect(
        resolved,
        '/home/dev/.cache/puppeteer/chrome/linux-155.0.0/chrome-linux64/chrome',
      );
    });

    test('falls back to /tmp/puppeteer_chrome then Playwright then system', () {
      const playwrightChrome =
          '/home/dev/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome';
      final resolved = resolveChromeBinary(
        environment: const <String, String>{'HOME': '/home/dev'},
        fileExists: (String path) => path == playwrightChrome,
        listSubdirectories: (String dir) {
          if (dir == '/home/dev/.cache/ms-playwright') {
            return <String>['/home/dev/.cache/ms-playwright/chromium-1243'];
          }
          return const <String>[];
        },
      );
      expect(resolved, playwrightChrome);

      final macResolved = resolveChromeBinary(
        environment: const <String, String>{},
        fileExists: (String path) =>
            path ==
            '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        listSubdirectories: (_) => const <String>[],
      );
      expect(
        macResolved,
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      );
    });

    test('throws ChromeLaunchException when no browser is found', () {
      expect(
        () => resolveChromeBinary(
          environment: const <String, String>{},
          fileExists: (_) => false,
          listSubdirectories: (_) => const <String>[],
        ),
        throwsA(isA<ChromeLaunchException>()),
      );
    });
  });

  group('buildChromeLaunchArgs & buildChromeEnvironment', () {
    test('enforces launch security and viewport invariants', () {
      final args = buildChromeLaunchArgs(const ChromeLaunchOptions());
      expect(
        args,
        containsAll(<String>[
          '--remote-debugging-port=0',
          '--headless=new',
          '--no-first-run',
          '--no-default-browser-check',
          '--password-store=basic',
          '--window-size=1440,900',
          'about:blank',
        ]),
      );
      expect(args, isNot(contains('--disable-dev-shm-usage')));
      expect(args, isNot(contains('--remote-allow-origins=*')));
      expect(args, isNot(contains('--no-proxy-server')));
      expect(args, isNot(contains('--no-sandbox')));
      expect(args, isNot(contains(startsWith('--user-data-dir='))));
    });

    test('supports custom viewport, profile dir, and proxy/sandbox flags', () {
      final profile = Directory('/tmp/fwa_test_profile');
      final args = buildChromeLaunchArgs(
        ChromeLaunchOptions(
          width: 1280,
          height: 720,
          userDataDir: profile,
          headless: false,
          noProxyServer: true,
          noSandbox: true,
          extraFlags: const <String>['--enable-logging'],
        ),
      );
      expect(args, contains('--window-size=1280,720'));
      expect(args, contains('--user-data-dir=/tmp/fwa_test_profile'));
      expect(args, contains('--no-proxy-server'));
      expect(args, contains('--no-sandbox'));
      expect(args, contains('--enable-logging'));
      expect(args, isNot(contains('--headless=new')));
      expect(args, isNot(contains('--disable-dev-shm-usage')));
      expect(args, isNot(contains('--remote-allow-origins=*')));
    });

    test('sets GSETTINGS_BACKEND=memory on Linux while preserving env', () {
      final linuxEnv = buildChromeEnvironment(
        baseEnvironment: const <String, String>{'FOO': 'bar'},
        isLinux: true,
      );
      expect(linuxEnv, containsPair('FOO', 'bar'));
      expect(linuxEnv, containsPair('GSETTINGS_BACKEND', 'memory'));

      final macEnv = buildChromeEnvironment(
        baseEnvironment: const <String, String>{'FOO': 'bar'},
        isLinux: false,
      );
      expect(macEnv, containsPair('FOO', 'bar'));
      expect(macEnv, isNot(contains('GSETTINGS_BACKEND')));
    });
  });

  group('stderr parsing & data models', () {
    test('parses DevTools WebSocket URL from stderr lines', () {
      expect(
        parseDevToolsWsUrl(
          'DevTools listening on ws://127.0.0.1:41234/devtools/browser/abc-123',
        ),
        'ws://127.0.0.1:41234/devtools/browser/abc-123',
      );
      expect(parseDevToolsWsUrl('[INFO] starting browser'), isNull);
    });

    test('detects fatal DevTools stderr lines', () {
      expect(
        isDevToolsFatalStderrLine(
          '[ERROR] Cannot start http server for devtools.',
        ),
        isTrue,
      );
      expect(
        isDevToolsFatalStderrLine('DevTools listening on ws://x'),
        isFalse,
      );
    });

    test('CdpNetworkRecord classifies source and serializes wire bytes', () {
      final record =
          CdpNetworkRecord(
              requestId: '1',
              url: 'https://example.com/main.dart.wasm',
              method: 'GET',
            )
            ..status = 200
            ..mimeType = 'application/wasm'
            ..encodedDataLength = 4096;
      expect(record.path, '/main.dart.wasm');
      expect(record.source, 'network');
      expect(record.isFromCache, isFalse);
      expect(record.toJson(), containsPair('encodedDataLength', 4096));

      record.fromDiskCache = true;
      expect(record.source, 'disk-cache');
      expect(record.isFromCache, isTrue);
    });
  });

  group(
    'ChromeCdpSession live integration',
    timeout: const Timeout(Duration(seconds: 60)),
    skip: _hasLocalChrome() ? false : 'No local Chrome binary installed',
    () {
      late HttpServer server;

      setUp(() async {
        server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen((HttpRequest request) {
            request.response
              ..headers.contentType = ContentType.html
              ..headers.set('cache-control', 'no-cache')
              ..write(
                '<!doctype html><html><head><title>CDP Smoke</title></head> '
                '<body><h1>Hello CDP</h1> '
                '<button id="btn">Click</button> '
                '<script>console.error("smoke-error");</script> '
                '</body></html>',
              )
              ..close();
          });
      });

      tearDown(() async {
        await server.close(force: true);
      });

      test('launches ephemeral Chrome, navigates, evaluates, screenshots, '
          'reads AXTree/metrics, and closes cleanly', () async {
        final session = await ChromeCdpSession.launch(
          options: const ChromeLaunchOptions(
            width: 1024,
            height: 768,
            noProxyServer: true,
          ),
        );
        addTearDown(session.close);

        await session.addScriptToEvaluateOnNewDocument(
          'window.__injectedFromCdp = 42;',
        );
        final url = Uri.parse('http://127.0.0.1:${server.port}/');
        await session.navigate(url);
        await Future<void>.delayed(const Duration(milliseconds: 400));

        final evalResult = await session.evaluate(
          '({injected: window.__injectedFromCdp, title: document.title, '
          'w: window.innerWidth, h: window.innerHeight})',
        );
        expect(evalResult, isA<Map<Object?, Object?>>());
        final map = evalResult! as Map<Object?, Object?>;
        expect(map, containsPair('injected', 42));
        expect(map, containsPair('title', 'CDP Smoke'));

        expect(session.requests, isNotEmpty);
        expect(
          session.requests,
          contains(
            isA<CdpNetworkRecord>()
                .having((CdpNetworkRecord r) => r.url, 'url', url.toString())
                .having((CdpNetworkRecord r) => r.status, 'status', 200)
                .having(
                  (CdpNetworkRecord r) => r.encodedDataLength,
                  'encodedDataLength',
                  greaterThan(0),
                ),
          ),
        );
        expect(session.consoleErrors, contains('smoke-error'));

        await session.dispatchKey(
          key: 'Tab',
          code: 'Tab',
          windowsVirtualKeyCode: 9,
        );
        final activeId = await session.evaluate('document.activeElement?.id');
        expect(activeId, 'btn');

        final axNodes = await session.getFullAXTree();
        expect(axNodes, isNotEmpty);

        final metrics = await session.getPerformanceMetrics();
        expect(metrics, contains('JSHeapUsedSize'));

        final png = await session.captureScreenshot(
          clip: const <String, Object?>{
            'x': 0,
            'y': 0,
            'width': 100,
            'height': 100,
            'scale': 1,
          },
        );
        // PNG magic bytes: 89 50 4E 47
        expect(png, hasLength(greaterThan(20)));
        expect(png.sublist(0, 4), <int>[0x89, 0x50, 0x4E, 0x47]);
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
