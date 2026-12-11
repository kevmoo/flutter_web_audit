import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_web_audit/src/cdp_a11y_scripts.dart';
import 'package:flutter_web_audit/src/cdp_probe.dart';
import 'package:flutter_web_audit/src/chrome_cdp.dart';
import 'package:flutter_web_audit/src/findings.dart';
import 'package:flutter_web_audit/src/http_fetcher.dart';
import 'package:flutter_web_audit/src/png_contrast.dart';
import 'package:test/test.dart';

import 'src/finding_matchers.dart';

void main() {
  group('Pre-launch SSRF guard', () {
    test('blocks non-http(s) schemes before resolving Chrome binary', () async {
      const blockedSchemes = <String>[
        'file:///etc/passwd',
        'chrome://settings',
        'javascript:alert(1)',
        'data:text/html,<h1>hi</h1>',
        'ftp://example.com/file',
      ];
      for (final raw in blockedSchemes) {
        await expectLater(
          () => CdpProbe.run(
            Uri.parse(raw),
            options: const CdpProbeOptions(
              allowPrivateIps: true,
              chromeBinary: '/nonexistent/chrome/binary',
            ),
          ),
          throwsA(isA<SsrfBlockedException>()),
          reason: 'Expected SSRF rejection before Chrome launch for $raw',
        );
      }
    });

    test('blocks loopback, private, link-local, metadata, 6to4, Teredo, '
        'and NAT64 IPs when allowPrivateIps is false', () async {
      const blockedTargets = <String>[
        'http://127.0.0.1:8080/',
        'http://10.0.0.1/',
        'http://169.254.169.254/latest/meta-data/',
        'http://172.16.0.1/',
        'http://192.168.1.1/',
        'http://[::1]:8080/',
        'http://[::ffff:127.0.0.1]/',
        'http://[2002:7f00:0001::1]/',
        'http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/',
        'http://[64:ff9b::127.0.0.1]/',
      ];
      for (final raw in blockedTargets) {
        await expectLater(
          () => CdpProbe.run(
            Uri.parse(raw),
            options: const CdpProbeOptions(
              chromeBinary: '/nonexistent/chrome/binary',
            ),
          ),
          throwsA(isA<SsrfBlockedException>()),
          reason: 'Expected SSRF block before Chrome launch for $raw',
        );
      }
    });

    test('blocks hostnames resolving via DNS to private IPs before '
        'launching Chrome', () async {
      await expectLater(
        () => CdpProbe.run(
          Uri.parse('https://rebind.example.test/'),
          options: CdpProbeOptions(
            chromeBinary: '/nonexistent/chrome/binary',
            dnsLookup: (_) async => <InternetAddress>[
              InternetAddress('10.20.30.40'),
            ],
          ),
        ),
        throwsA(isA<SsrfBlockedException>()),
      );
    });
  });

  group('RuntimeFingerprint parsing', () {
    test('parses Skwasm dart2wasm runtime safely', () {
      final fp = RuntimeFingerprint.fromRawMap(
        const <Object?, Object?>{
          'hasFlutterView': true,
          'hasCanvas': true,
          'hasFlutterGlobal': true,
          'hasFlutterConfiguration': true,
          'hasSkwasmInstance': true,
          'hasCanvasKit': false,
          'skwasmMultiThreaded': true,
          'skwasmIsWimp': false,
          'skwasmLinearHeapBytes': 16777216,
          'crossOriginIsolated': true,
          'engineRevision': 'abc1234',
          'webglRenderer': 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))',
          'webglVendor': 'Google Inc. (Google)',
        },
        loadedUrls: const <String>[
          'https://app.example/main.dart.wasm',
          'https://app.example/canvaskit/skwasm.wasm',
        ],
      );

      expect(fp.renderer, 'skwasm');
      expect(fp.compileTarget, 'dart2wasm');
      expect(fp.skwasmMultiThreaded, isTrue);
      expect(fp.skwasmIsWimp, isFalse);
      expect(fp.skwasmLinearHeapBytes, 16777216);
      expect(fp.crossOriginIsolated, isTrue);
      expect(fp.isSoftwareRenderer, isTrue);
      expect(fp.engineRevision, 'abc1234');
    });

    test('parses CanvasKit dart2js and non-Flutter maps without null '
        'or type errors', () {
      final ck = RuntimeFingerprint.fromRawMap(
        const <Object?, Object?>{
          'hasFlutterView': true,
          'hasCanvas': true,
          'hasFlutterGlobal': true,
          'hasCanvasKit': true,
          'crossOriginIsolated': false,
          'webglRenderer': 'ANGLE (Apple, Apple M4, OpenGL 4.1)',
        },
        loadedUrls: const <String>['https://app.example/main.dart.js'],
      );
      expect(ck.renderer, 'canvaskit');
      expect(ck.compileTarget, 'dart2js');
      expect(ck.skwasmMultiThreaded, isNull);
      expect(ck.skwasmIsWimp, isNull);
      expect(ck.isSoftwareRenderer, isFalse);

      final nonFlutter = RuntimeFingerprint.fromRawMap(
        const <Object?, Object?>{},
      );
      expect(nonFlutter.renderer, 'unknown');
      expect(nonFlutter.compileTarget, 'unknown');
      expect(nonFlutter.hasFlutterView, isFalse);
      expect(nonFlutter.isSoftwareRenderer, isFalse);
    });

    test('classifies custom-named *.dart.js entrypoints as dart2js and '
        'app_code', () {
      const rawCanvasKit = <Object?, Object?>{
        'hasFlutterView': true,
        'hasCanvas': true,
        'hasCanvasKit': true,
        'hasFlutterConfiguration': true,
      };
      final customFp = RuntimeFingerprint.fromRawMap(
        rawCanvasKit,
        loadedUrls: const <String>[
          'https://demo.invoiceninja.com/main.foss.dart.js?v=5.14.1',
        ],
      );
      expect(customFp.compileTarget, 'dart2js');

      final hashedFp = RuntimeFingerprint.fromRawMap(
        rawCanvasKit,
        loadedUrls: const <String>[
          'https://app.example/sub/APP.DART.5F77F974.JS?v=2',
        ],
      );
      expect(hashedFp.compileTarget, 'dart2js');

      final nonDartFp = RuntimeFingerprint.fromRawMap(
        rawCanvasKit,
        loadedUrls: const <String>[
          'https://app.example/dart.js',
          'https://app.example/main.foss.dart.js.map',
          'https://app.example/js/pdf.min.js',
        ],
      );
      expect(nonDartFp.compileTarget, 'unknown');

      final customAppJs =
          CdpNetworkRecord(
              requestId: '1',
              url: 'https://demo.invoiceninja.com/main.foss.dart.js?v=5.14.1',
              method: 'GET',
            )
            ..mimeType = 'application/javascript'
            ..encodedDataLength = 3959891;
      final hashedAppJs =
          CdpNetworkRecord(
              requestId: '2',
              url: 'https://app.example/sub/app.dart.5f77f974.js',
              method: 'GET',
            )
            ..mimeType = 'application/javascript'
            ..encodedDataLength = 500000;
      final thirdPartyJs =
          CdpNetworkRecord(
              requestId: '3',
              url: 'https://demo.invoiceninja.com/js/pdf.min.js',
              method: 'GET',
            )
            ..mimeType = 'application/javascript'
            ..encodedDataLength = 400000;
      final plainDartJs =
          CdpNetworkRecord(
              requestId: '4',
              url: 'https://app.example/dart.js',
              method: 'GET',
            )
            ..mimeType = 'application/javascript'
            ..encodedDataLength = 100000;

      final top = extractTopColdAssets(<CdpNetworkRecord>[
        customAppJs,
        hashedAppJs,
        thirdPartyJs,
        plainDartJs,
      ], 4959891);
      final byPath = <String, TopColdAsset>{for (final a in top) a.path: a};
      expect(
        byPath,
        containsPair(
          '/main.foss.dart.js',
          isA<TopColdAsset>().having(
            (TopColdAsset a) => a.category,
            'category',
            'app_code',
          ),
        ),
      );
      expect(
        byPath,
        containsPair(
          '/sub/app.dart.5f77f974.js',
          isA<TopColdAsset>().having(
            (TopColdAsset a) => a.category,
            'category',
            'app_code',
          ),
        ),
      );
      expect(
        byPath,
        containsPair(
          '/js/pdf.min.js',
          isA<TopColdAsset>().having(
            (TopColdAsset a) => a.category,
            'category',
            'script',
          ),
        ),
      );
      expect(
        byPath,
        containsPair(
          '/dart.js',
          isA<TopColdAsset>().having(
            (TopColdAsset a) => a.category,
            'category',
            'script',
          ),
        ),
      );
    });
  });

  group('Pure-Dart detectors (stutter, keyboard trap, duplicate URLs)', () {
    test('detects stuttered duplicate labels without false positives', () {
      expect(isStutteredLabel('Bold (Ctrl+B) Bold (Ctrl+B)'), isTrue);
      expect(isStutteredLabel('Save\nSave'), isTrue);
      expect(isStutteredLabel('Zoom in, Zoom in'), isTrue);
      expect(isStutteredLabel('Bold (Ctrl+B)'), isFalse);
      expect(isStutteredLabel('100 100'), isFalse);
      expect(isStutteredLabel('OK'), isFalse);
    });

    test('detects WCAG 2.1.2 keyboard focus traps and ignores cycles', () {
      const trappedSteps = <KeyboardStep>[
        KeyboardStep(key: 'Tab', tag: 'button', id: 'a', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'textarea', id: 'ed', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'textarea', id: 'ed', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'textarea', id: 'ed', isBody: false),
        KeyboardStep(
          key: 'Shift+Tab',
          tag: 'textarea',
          id: 'ed',
          isBody: false,
        ),
        KeyboardStep(key: 'Escape', tag: 'textarea', id: 'ed', isBody: false),
      ];
      final trap = detectKeyboardTrap(trappedSteps, focusableCount: 4);
      expect(trap.trapped, isTrue);
      expect(trap.element, contains('textarea#ed'));

      final singleControl = detectKeyboardTrap(trappedSteps, focusableCount: 1);
      expect(singleControl.trapped, isFalse);

      const healthyCycle = <KeyboardStep>[
        KeyboardStep(key: 'Tab', tag: 'button', id: 'a', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'button', id: 'b', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'button', id: 'a', isBody: false),
        KeyboardStep(key: 'Tab', tag: 'button', id: 'b', isBody: false),
        KeyboardStep(key: 'Shift+Tab', tag: 'button', id: 'a', isBody: false),
      ];
      expect(
        detectKeyboardTrap(healthyCycle, focusableCount: 2).trapped,
        isFalse,
      );
    });

    test('finds duplicate network asset URLs while ignoring memory cache', () {
      final font1 = CdpNetworkRecord(
        requestId: '1',
        url: 'https://app.example/assets/fonts/Inter.ttf',
        method: 'GET',
      )..status = 200;
      final font2 = CdpNetworkRecord(
        requestId: '2',
        url: 'https://app.example/assets/fonts/Inter.ttf#v1',
        method: 'GET',
      )..status = 200;
      final cached1 = CdpNetworkRecord(
        requestId: '3',
        url: 'https://app.example/logo.png',
        method: 'GET',
      )..status = 200;
      final cached2 =
          CdpNetworkRecord(
              requestId: '4',
              url: 'https://app.example/logo.png',
              method: 'GET',
            )
            ..status = 200
            ..fromMemoryCache = true;

      final dups = findDuplicateAssetUrls(<CdpNetworkRecord>[
        font1,
        font2,
        cached1,
        cached2,
      ]);
      expect(dups, <String>['https://app.example/assets/fonts/Inter.ttf']);
    });
  });

  group('Pure-Dart PNG focus contrast & WCAG 1.4.11 math', () {
    test('measures M3 0.10-alpha overlay (~1.25:1) and high-contrast ring', () {
      final whitePng = _buildSyntheticPng(
        width: 12,
        height: 12,
        r: 255,
        g: 255,
        b: 255,
      );
      final m3OverlayPng = _buildSyntheticPng(
        width: 12,
        height: 12,
        r: 230,
        g: 230,
        b: 230,
        filterType: 1,
      );
      final m3Diff = computePngFocusContrast(whitePng, m3OverlayPng);
      expect(m3Diff, isNotNull);
      expect(m3Diff!.changedPixels, 144);
      expect(m3Diff.contrastRatio, inInclusiveRange(1.20, 1.30));

      final blueRingPng = _buildSyntheticPng(
        width: 12,
        height: 12,
        r: 26,
        g: 115,
        b: 232,
        filterType: 4,
      );
      final ringDiff = computePngFocusContrast(whitePng, blueRingPng);
      expect(ringDiff, isNotNull);
      expect(ringDiff!.contrastRatio, greaterThan(4.0));

      final unchanged = computePngFocusContrast(whitePng, whitePng);
      expect(unchanged, isNotNull);
      expect(unchanged!.changedPixels, 0);
      expect(unchanged.contrastRatio, 1.0);
    });

    test('returns null cleanly on malformed PNG bytes', () {
      final bad = Uint8List.fromList(<int>[1, 2, 3, 4]);
      expect(computePngFocusContrast(bad, bad), isNull);
    });
  });

  group('Finding classification & attribution', () {
    test('suppresses >50ms long tasks under SwiftShader and flags them on '
        'hardware GPU', () {
      const coldWithTasks = ColdBootMetrics(
        wireBytes: 500000,
        requestCount: 10,
        longTaskCount: 4,
        totalLongTaskMs: 680,
        maxLongTaskMs: 260,
      );
      const swRuntime = RuntimeFingerprint(
        hasFlutterView: true,
        hasCanvas: true,
        hasFlutterGlobal: true,
        hasFlutterConfiguration: false,
        renderer: 'skwasm',
        compileTarget: 'dart2wasm',
        hasCanvasKit: false,
        crossOriginIsolated: true,
        webglRenderer: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader))',
        isSoftwareRenderer: true,
      );

      final swFindings = classifyProbeFindings(
        flutterReady: true,
        detectedIframeUrl: null,
        followedIframe: false,
        runtime: swRuntime,
        coldBoot: coldWithTasks,
        a11y: const A11yProbeSummary(),
      );
      expect(
        swFindings,
        isNot(contains(isAuditFinding(id: .probeMainThreadLongTasks))),
      );
      expect(
        swFindings,
        contains(
          isAuditFinding(
            id: .probeSoftwareWebGl,
            owner: .platform,
            severity: .info,
            detail: contains('Suppressed 4 long task(s)'),
          ),
        ),
      );

      const hwRuntime = RuntimeFingerprint(
        hasFlutterView: true,
        hasCanvas: true,
        hasFlutterGlobal: true,
        hasFlutterConfiguration: false,
        renderer: 'skwasm',
        compileTarget: 'dart2wasm',
        hasCanvasKit: false,
        crossOriginIsolated: true,
        webglRenderer: 'ANGLE (Apple, Apple M4)',
        isSoftwareRenderer: false,
      );
      final hwFindings = classifyProbeFindings(
        flutterReady: true,
        detectedIframeUrl: null,
        followedIframe: false,
        runtime: hwRuntime,
        coldBoot: coldWithTasks,
        a11y: const A11yProbeSummary(),
      );
      expect(
        hwFindings,
        contains(
          isAuditFinding(
            id: .probeMainThreadLongTasks,
            owner: .app,
            severity: .warn,
          ),
        ),
      );
    });

    test('classifies warm 304 revalidations, uncached reloads, duplicate '
        'fonts, IME traps, keyboard traps, stuttered labels, silent blurs, '
        'and M3 focus ceiling with correct owners', () {
      const runtime = RuntimeFingerprint(
        hasFlutterView: true,
        hasCanvas: true,
        hasFlutterGlobal: true,
        hasFlutterConfiguration: false,
        renderer: 'skwasm',
        compileTarget: 'dart2wasm',
        hasCanvasKit: false,
        crossOriginIsolated: false,
        isSoftwareRenderer: false,
      );
      const cold = ColdBootMetrics(
        wireBytes: 2000000,
        requestCount: 15,
        duplicateAssetUrls: <String>[
          'https://app.example/assets/fonts/Roboto.ttf',
        ],
      );
      const warm = WarmReloadMetrics(
        coldWireBytes: 2000000,
        warmWireBytes: 1600000,
        requestCount: 15,
        fromDiskCacheCount: 1,
        revalidated304Count: 9,
        uncachedNetworkCount: 5,
      );
      const a11y = A11yProbeSummary(
        domSemanticsNodeCount: 25,
        axNonIgnoredNodeCount: 30,
        stutteredLabels: <String>['Bold (Ctrl+B) Bold (Ctrl+B)'],
        unlabeledInputCount: 1,
        unlabeledInputs: <String>['input#search'],
        hasRootWrappingMenubar: true,
        offscreenImeInputs: <OffscreenImeInput>[
          OffscreenImeInput(
            tag: 'textarea',
            x: -10000,
            y: -10000,
            width: 1,
            height: 1,
          ),
        ],
        focusableCount: 4,
        keyboardTrapDetected: true,
        keyboardTrapElement: 'textarea#editor',
        silentReparentBlurCount: 2,
        silentReparentBlurs: <String>['input#field (blur_detached_element)'],
        focusContrastSamples: <FocusContrastSample>[
          FocusContrastSample(
            tag: 'flt-semantics',
            role: 'button',
            ariaLabel: 'Save',
            contrastRatio: 1.25,
            changedPixelCount: 120,
          ),
          FocusContrastSample(
            tag: 'flt-semantics',
            role: 'button',
            ariaLabel: 'Ghost',
            contrastRatio: 1.0,
          ),
        ],
      );

      final findings = classifyProbeFindings(
        flutterReady: true,
        detectedIframeUrl: null,
        followedIframe: false,
        runtime: runtime,
        coldBoot: cold,
        warmReload: warm,
        a11y: a11y,
        a11yFocusRequested: true,
      );

      expect(
        findings,
        contains(isAuditFinding(id: .probeSkwasmSingleThreaded, owner: .app)),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeDuplicateFontFetches, owner: .app)),
      );
      expect(
        findings,
        contains(
          isAuditFinding(id: .probeExcessive304Revalidations, owner: .app),
        ),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeUncachedWarmPayloads, owner: .app)),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeOffscreenImeTrap, owner: .app)),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeKeyboardFocusTrap,
            owner: .app,
            severity: .fail,
          ),
        ),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeStutteredA11yLabels, owner: .app)),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeUnlabeledInputs, owner: .app)),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeMissingHeadingRole, owner: .app)),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeRootWrappingMenubar, owner: .app)),
      );

      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeSilentReparentBlur,
            owner: .platform,
            upstreamIssue: 'https://github.com/flutter/flutter/pull/192963',
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeM3FocusContrastCeiling,
            owner: .platform,
            upstreamIssue: 'https://github.com/flutter/flutter/issues/186044',
          ),
        ),
      );
      expect(
        findings,
        contains(isAuditFinding(id: .probeFocusContrastLow, owner: .app)),
      );
    });

    test('classifies PR-NET-03, PR-A11Y-10, PR-A11Y-11, 1.06 focus cutoff, '
        'GitHub Pages COI, and max-age warm-cache caveat', () {
      const rt = RuntimeFingerprint(
        hasFlutterView: true,
        hasCanvas: true,
        hasFlutterGlobal: true,
        hasFlutterConfiguration: true,
        renderer: 'skwasm',
        compileTarget: 'dart2wasm',
        hasCanvasKit: false,
        crossOriginIsolated: false,
        isSoftwareRenderer: false,
      );
      const cold = ColdBootMetrics(
        wireBytes: 2600000,
        requestCount: 10,
        topAssets: <TopColdAsset>[
          TopColdAsset(
            url: 'https://www.gstatic.com/skwasm.wasm',
            path: '/skwasm.wasm',
            wireBytes: 1250000,
            category: 'engine',
            percentOfColdBoot: 48.1,
          ),
          TopColdAsset(
            url: 'https://kevmoo.github.io/app/assets/hero.jpg',
            path: '/app/assets/hero.jpg',
            wireBytes: 656000,
            category: 'image',
            mimeType: 'image/jpeg',
            percentOfColdBoot: 25.2,
          ),
        ],
      );
      const warm = WarmReloadMetrics(
        coldWireBytes: 2600000,
        warmWireBytes: 0,
        requestCount: 10,
        fromDiskCacheCount: 10,
        revalidated304Count: 0,
        uncachedNetworkCount: 0,
        entrypointDiskCachedWithMaxAge: true,
        entrypointCacheControl: 'max-age=600',
      );
      final a11y = A11yProbeSummary(
        domSemanticsNodeCount: 20,
        axNonIgnoredNodeCount: 20,
        unlabeledInteractiveCount: 2,
        unlabeledInteractiveControls: const <UnlabeledInteractiveControl>[
          UnlabeledInteractiveControl(
            role: 'button',
            nodeId: '47',
            ancestorLabel: 'Reset',
          ),
          UnlabeledInteractiveControl(
            role: 'button',
            nodeId: '50',
            ancestorLabel: 'Hint',
          ),
        ],
        smallHitTargetCount: 1,
        smallHitTargets: const <SmallHitTarget>[
          SmallHitTarget(
            tag: 'flt-semantics',
            role: 'button',
            ariaLabel: '59cd562',
            width: 45,
            height: 16,
          ),
        ],
        focusContrastSamples: <FocusContrastSample>[
          const FocusContrastSample(
            tag: 'flt-semantics',
            role: 'tab',
            ariaLabel: 'SIMPLE',
            contrastRatio: 1.16,
            changedPixelCount: 40,
          ),
          for (var i = 1; i <= 5; i++)
            FocusContrastSample(
              tag: 'flt-semantics',
              role: 'button',
              ariaLabel: '$i',
              contrastRatio: i.isEven ? 1.03 : 1.02,
              changedPixelCount: 2,
            ),
        ],
      );

      final findings = classifyProbeFindings(
        flutterReady: true,
        detectedIframeUrl: null,
        followedIframe: false,
        runtime: rt,
        coldBoot: cold,
        warmReload: warm,
        a11y: a11y,
        a11yFocusRequested: true,
        finalUrl: 'https://kevmoo.github.io/app/',
        landingServerHeader: 'GitHub.com',
      );
      expect(
        findings,
        contains(
          isAuditFinding(id: .probeSkwasmSingleThreaded, owner: .platform),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeLargeNonCodeAssets,
            owner: .app,
            impactBytes: 656000,
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeWarmCacheOk,
            detail: contains('max-age=600'),
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeMissingHeadingRole,
            detail: isNot(contains('table')),
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeUnlabeledInteractive,
            owner: .app,
            detail: contains('wrapped by "Reset"'),
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeSmallHitTarget,
            owner: .app,
            detail: contains('45x16px'),
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeM3FocusContrastCeiling,
            detail: contains('1 of 6'),
          ),
        ),
      );
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeFocusContrastLow,
            detail: allOf(contains('5 control(s)'), contains('and 1 more')),
          ),
        ),
      );
    });

    test(
      'findUnlabeledInteractiveControls catches tooltip-wrapped empty buttons',
      () {
        final axNodes = <Map<String, Object?>>[
          <String, Object?>{
            'nodeId': '46',
            'ignored': false,
            'role': <String, Object?>{'value': 'generic'},
            'name': <String, Object?>{'value': 'Reset'},
            'childIds': <String>['47'],
          },
          <String, Object?>{
            'nodeId': '47',
            'parentId': '46',
            'ignored': false,
            'role': <String, Object?>{'value': 'button'},
            'name': <String, Object?>{'value': ''},
            'properties': <Map<String, Object?>>[
              <String, Object?>{
                'name': 'focusable',
                'value': <String, Object?>{'value': true},
              },
            ],
          },
          <String, Object?>{
            'nodeId': '48',
            'ignored': false,
            'role': <String, Object?>{'value': 'checkbox'},
            'name': <String, Object?>{'value': 'Auto play'},
            'properties': <Map<String, Object?>>[
              <String, Object?>{
                'name': 'focusable',
                'value': <String, Object?>{'value': true},
              },
            ],
          },
          <String, Object?>{
            'nodeId': '49',
            'ignored': false,
            'role': <String, Object?>{'value': 'button'},
            'name': <String, Object?>{'value': ''},
            'properties': <Map<String, Object?>>[
              <String, Object?>{
                'name': 'focusable',
                'value': <String, Object?>{'value': true},
              },
              <String, Object?>{
                'name': 'disabled',
                'value': <String, Object?>{'value': true},
              },
            ],
          },
          <String, Object?>{
            'nodeId': '50',
            'ignored': true,
            'role': <String, Object?>{'value': 'button'},
            'name': <String, Object?>{'value': ''},
            'properties': <Map<String, Object?>>[
              <String, Object?>{
                'name': 'focusable',
                'value': <String, Object?>{'value': true},
              },
            ],
          },
        ];

        final found = findUnlabeledInteractiveControls(axNodes);
        expect(found, hasLength(1));
        expect(found.single.role, 'button');
        expect(found.single.nodeId, '47');
        expect(found.single.ancestorLabel, 'Reset');
      },
    );

    test(
      'extractTopColdAssets classifies subpath images separately from engine '
      'and app wasm',
      () {
        final heroImg =
            CdpNetworkRecord(
                requestId: '1',
                url: 'https://example.com/skwasm-demo/assets/hero.jpg',
                method: 'GET',
              )
              ..mimeType = 'image/jpeg'
              ..encodedDataLength = 300000;
        final engineWasm =
            CdpNetworkRecord(
                requestId: '2',
                url:
                    'https://www.gstatic.com/flutter-canvaskit/rev/skwasm.wasm',
                method: 'GET',
              )
              ..mimeType = 'application/wasm'
              ..encodedDataLength = 1200000;
        final customWasm =
            CdpNetworkRecord(
                requestId: '3',
                url: 'https://example.com/skwasm-demo/decoder.wasm',
                method: 'GET',
              )
              ..mimeType = 'application/wasm'
              ..encodedDataLength = 250000;

        final top = extractTopColdAssets(<CdpNetworkRecord>[
          heroImg,
          engineWasm,
          customWasm,
        ], 1750000);
        final byPath = <String, TopColdAsset>{for (final a in top) a.path: a};
        expect(
          byPath,
          containsPair(
            '/skwasm-demo/assets/hero.jpg',
            isA<TopColdAsset>().having(
              (TopColdAsset a) => a.category,
              'category',
              'image',
            ),
          ),
        );
        expect(
          byPath,
          containsPair(
            '/flutter-canvaskit/rev/skwasm.wasm',
            isA<TopColdAsset>().having(
              (TopColdAsset a) => a.category,
              'category',
              'engine',
            ),
          ),
        );
        expect(
          byPath,
          containsPair(
            '/skwasm-demo/decoder.wasm',
            isA<TopColdAsset>().having(
              (TopColdAsset a) => a.category,
              'category',
              'app_code',
            ),
          ),
        );
      },
    );

    test('serializes ProbeReport cleanly to JSON and remains OSS-clean', () {
      const report = ProbeReport(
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
        coldBoot: ColdBootMetrics(
          wireBytes: 120000,
          requestCount: 4,
          flutterViewMountMs: 180,
          canvasMountMs: 210,
          firstPostBootRafMs: 240,
          jsHeapUsedBytes: 4200000,
        ),
        warmReload: WarmReloadMetrics(
          coldWireBytes: 120000,
          warmWireBytes: 1200,
          requestCount: 4,
          fromDiskCacheCount: 3,
          revalidated304Count: 1,
          uncachedNetworkCount: 0,
          flutterViewMountMs: 90,
        ),
        a11y: A11yProbeSummary(
          semanticsPlaceholderFound: true,
          semanticsActivated: true,
          semanticsHostFound: true,
          domSemanticsNodeCount: 12,
          axTreeNodeCount: 20,
          axNonIgnoredNodeCount: 18,
          presentStructuralRoles: <String>['heading'],
          missingStructuralRoles: <String>['list', 'table'],
        ),
        findings: <AuditFinding>[],
      );

      final encoded = jsonEncode(report.toJson());
      final decoded = jsonDecode(encoded) as Map<String, Object?>;
      expect(decoded, containsPair('url', 'https://example.com/'));
      expect(decoded, containsPair('final_url', 'https://example.com/app/'));
      expect(
        decoded,
        containsPair('detected_iframe_url', 'https://example.com/app/'),
      );
      expect(decoded, containsPair('followed_iframe', isTrue));
      expect(decoded, containsPair('flutter_ready', isTrue));
      expect(
        decoded,
        containsPair('warm_reload', containsPair('wire_bytes_saved', 118800)),
      );
      expect(decoded, containsPair('summary', containsPair('fail', 0)));

      final allScripts = <String>[
        coldBootMonitorScript,
        readinessCheckScript,
        runtimeFingerprintScript,
        focusReparentTracerScript,
        activateSemanticsScript,
        inspectDomA11yScript,
        readSilentReparentBlursScript,
      ].join('\n').toLowerCase();
      expect(allScripts, isNot(contains('corp.')));
      expect(allScripts, isNot(contains('http://')));
      expect(allScripts, isNot(contains('https://')));
    });
  });

  group(
    'CdpProbe live Chrome mock-HTML integration',
    timeout: const Timeout(Duration(seconds: 60)),
    skip: _hasLocalChrome() ? false : 'No local Chrome binary installed',
    () {
      late HttpServer server;

      setUp(() async {
        server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen(_handleMockRequest);
      });

      tearDown(() async {
        await server.close(force: true);
      });

      test(
        'probes mock Flutter app with cold+warm disk cache, strict img-src '
        'CSP focus contrast, scroll-shift guard, semantics activation, '
        'stuttered label, unlabeled input, and off-screen IME trap',
        () async {
          final url = Uri.parse('http://127.0.0.1:${server.port}/flutter-app');
          final report = await CdpProbe.run(
            url,
            options: const CdpProbeOptions(
              allowPrivateIps: true,
              warm: true,
              a11yFocus: true,
              timeout: Duration(seconds: 20),
            ),
          );

          expect(report.flutterReady, isTrue);
          expect(report.runtime.hasFlutterView, isTrue);
          expect(report.runtime.hasCanvas, isTrue);
          expect(report.runtime.renderer, 'skwasm');
          expect(report.runtime.skwasmMultiThreaded, isTrue);
          expect(report.runtime.skwasmIsWimp, isFalse);
          expect(report.coldBoot.wireBytes, greaterThan(0));
          expect(report.coldBoot.flutterViewMountMs, isNotNull);
          expect(report.coldBoot.jsHeapUsedBytes, greaterThan(0));
          expect(
            report.coldBoot.duplicateAssetUrls,
            contains('http://127.0.0.1:${server.port}/assets/fonts/Demo.ttf'),
          );
          expect(
            report.findings,
            contains(
              isAuditFinding(id: .probeDuplicateFontFetches, owner: .app),
            ),
          );

          expect(report.warmReload, isNotNull);
          expect(
            report.warmReload!.fromDiskCacheCount,
            greaterThanOrEqualTo(1),
          );
          expect(
            report.warmReload!.warmWireBytes,
            lessThan(report.coldBoot.wireBytes),
          );

          expect(report.a11y.semanticsPlaceholderFound, isTrue);
          expect(report.a11y.semanticsActivated, isTrue);
          expect(report.a11y.domSemanticsNodeCount, greaterThanOrEqualTo(3));
          expect(
            report.a11y.stutteredLabels,
            contains('Bold (Ctrl+B) Bold (Ctrl+B)'),
          );
          expect(report.a11y.unlabeledInputCount, greaterThanOrEqualTo(1));
          expect(report.a11y.hasOffscreenImeTrap, isTrue);
          expect(report.a11y.hasRootWrappingMenubar, isTrue);

          final samples = report.a11y.focusContrastSamples;
          expect(samples, isNotEmpty);
          final highContrast = samples.firstWhere(
            (FocusContrastSample s) => s.id == 'btn-high',
          );
          expect(highContrast.skipped, isFalse);
          expect(highContrast.passesWcag1411, isTrue);

          final m3Low = samples.firstWhere(
            (FocusContrastSample s) => s.id == 'btn-m3',
          );
          expect(m3Low.skipped, isFalse);
          expect(m3Low.isM3TenPercentCeiling, isTrue);

          final shifted = samples.firstWhere(
            (FocusContrastSample s) => s.id == 'btn-shift',
          );
          expect(shifted.skipped, isTrue);
          expect(shifted.skipReason, 'element_shifted_on_focus');
        },
      );

      test('resolves JS-hydrated wrapper iframe and probes embedded Flutter '
          'URL', () async {
        final url = Uri.parse('http://127.0.0.1:${server.port}/wrapper');
        final report = await CdpProbe.run(
          url,
          options: const CdpProbeOptions(
            allowPrivateIps: true,
            timeout: Duration(seconds: 20),
          ),
        );

        expect(
          report.detectedIframeUrl,
          'http://127.0.0.1:${server.port}/flutter-app',
        );
        expect(report.followedIframe, isTrue);
        expect(report.finalUrl, 'http://127.0.0.1:${server.port}/flutter-app');
        expect(report.flutterReady, isTrue);
      });

      test('detects WCAG 2.1.2 keyboard focus trap and silentReparentBlur in '
          'real Chrome', () async {
        final trapUrl = Uri.parse('http://127.0.0.1:${server.port}/trap');
        final trapReport = await CdpProbe.run(
          trapUrl,
          options: const CdpProbeOptions(
            allowPrivateIps: true,
            timeout: Duration(seconds: 15),
          ),
        );
        expect(trapReport.a11y.keyboardTrapDetected, isTrue);
        expect(
          trapReport.findings,
          contains(isAuditFinding(id: .probeKeyboardFocusTrap)),
        );

        final blurUrl = Uri.parse('http://127.0.0.1:${server.port}/reparent');
        final blurReport = await CdpProbe.run(
          blurUrl,
          options: const CdpProbeOptions(
            allowPrivateIps: true,
            timeout: Duration(seconds: 15),
          ),
        );
        expect(
          blurReport.a11y.silentReparentBlurCount,
          greaterThanOrEqualTo(1),
        );
        expect(
          blurReport.findings,
          contains(
            isAuditFinding(id: .probeSilentReparentBlur, owner: .platform),
          ),
        );
      });

      test('ignores unrelated text/sibling mutations on Tab wrap but catches '
          'synchronous element and ancestor reparenting', () async {
        const probeOptions = CdpProbeOptions(
          allowPrivateIps: true,
          timeout: Duration(seconds: 15),
        );

        final benignReport = await CdpProbe.run(
          Uri.parse('http://127.0.0.1:${server.port}/benign-dom-churn'),
          options: probeOptions,
        );
        expect(benignReport.a11y.silentReparentBlurCount, 0);
        expect(
          benignReport.findings,
          isNot(contains(isAuditFinding(id: .probeSilentReparentBlur))),
        );

        final syncReparentReport = await CdpProbe.run(
          Uri.parse('http://127.0.0.1:${server.port}/reparent-sync'),
          options: probeOptions,
        );
        expect(
          syncReparentReport.a11y.silentReparentBlurCount,
          greaterThanOrEqualTo(1),
        );

        final ancestorReport = await CdpProbe.run(
          Uri.parse('http://127.0.0.1:${server.port}/reparent-ancestor'),
          options: probeOptions,
        );
        expect(
          ancestorReport.a11y.silentReparentBlurCount,
          greaterThanOrEqualTo(1),
        );
      });
    },
  );

  _registerAncestorLabelTests();
  _registerRegressionTests();
}

void _registerAncestorLabelTests() {
  group('PR-A11Y-10 wrapper ancestor label filtering & capping', () {
    test('rejects multi-child layout containers and emits generic PR-A11Y-10 '
        'remediation', () {
      for (final containerRole in const <String>['generic', 'none', 'group']) {
        final axNodes = <Map<String, Object?>>[
          _axWrapperNode(
            nodeId: '1',
            name: 'Outer Tooltip',
            childIds: const <String>['2'],
          ),
          _axWrapperNode(
            nodeId: '2',
            parentId: '1',
            role: containerRole,
            name: 'Benchmark controls panel',
            childIds: const <String>['3', '4', '5'],
          ),
          _axUnlabeledButtonNode(nodeId: '3', parentId: '2'),
        ];

        final found = findUnlabeledInteractiveControls(axNodes);
        expect(found, <Matcher>[
          _isUnlabeledControl(
            role: 'button',
            nodeId: '3',
            ancestorLabel: isNull,
          ),
        ], reason: 'Expected $containerRole with >2 children to be rejected');

        final findings = _classifyUnlabeledInteractive(found);
        expect(
          findings,
          contains(
            isAuditFinding(
              id: .probeUnlabeledInteractive,
              owner: .app,
              severity: .warn,
              detail: allOf(
                contains('role=button (empty name)'),
                isNot(contains('wrapped by')),
              ),
              remediation: allOf(
                contains('Provide an explicit accessible name'),
                isNot(contains('outer Tooltip widget')),
              ),
            ),
          ),
        );
      }
    });

    test('rejects huge (>200-char) container labels without climbing', () {
      final hugeLabel = List<String>.filled(30, 'benchmark').join(' ');
      expect(hugeLabel.length, greaterThan(200));

      final axNodes = <Map<String, Object?>>[
        _axWrapperNode(
          nodeId: '1',
          name: 'Outer Short',
          childIds: const <String>['2'],
        ),
        _axWrapperNode(
          nodeId: '2',
          parentId: '1',
          name: hugeLabel,
          childIds: const <String>['3'],
        ),
        _axUnlabeledButtonNode(nodeId: '3', parentId: '2'),
      ];

      final found = findUnlabeledInteractiveControls(axNodes);
      expect(found, <Matcher>[
        _isUnlabeledControl(nodeId: '3', ancestorLabel: isNull),
      ]);

      final findings = _classifyUnlabeledInteractive(found);
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeUnlabeledInteractive,
            remediation: allOf(
              contains('Provide an explicit accessible name'),
              isNot(contains('outer Tooltip widget')),
            ),
          ),
        ),
      );
    });

    test('collapses whitespace and caps surviving 81..200-char wrapper labels '
        'to 80 chars with ellipsis', () {
      const rawLabel =
          '  Run   all\n\tselected   WebAssembly   vs   JavaScript\n'
          'benchmark   suites   and   compare   startup   timings   '
          'across   renderers  ';
      final collapsed = rawLabel.replaceAll(RegExp(r'\s+'), ' ').trim();
      expect(collapsed.length, inInclusiveRange(81, 200));

      final axNodes = <Map<String, Object?>>[
        _axWrapperNode(
          nodeId: '10',
          name: rawLabel,
          childIds: const <String>['11', '12'],
        ),
        _axUnlabeledButtonNode(nodeId: '11', parentId: '10'),
      ];

      final found = findUnlabeledInteractiveControls(axNodes);
      expect(found, <Matcher>[
        _isUnlabeledControl(
          ancestorLabel: allOf(
            hasLength(80),
            endsWith('...'),
            equals('${collapsed.substring(0, 77)}...'),
          ),
        ),
      ]);

      final findings = _classifyUnlabeledInteractive(found);
      expect(
        findings,
        contains(
          isAuditFinding(
            id: .probeUnlabeledInteractive,
            detail: contains('wrapped by "${collapsed.substring(0, 77)}..."'),
            remediation: contains('outer Tooltip widget'),
          ),
        ),
      );
    });

    test(
      'preserves exact 80-char and rejects 201-char collapsed boundaries',
      () {
        final exact80 = 'a' * 80;
        final exact200 = 'b' * 200;
        final over200 = 'c' * 201;

        final axNodes = <Map<String, Object?>>[
          _axWrapperNode(
            nodeId: '1',
            name: '  $exact80\n  ',
            childIds: const <String>['2'],
          ),
          _axUnlabeledButtonNode(nodeId: '2', parentId: '1'),
          _axWrapperNode(
            nodeId: '3',
            name: exact200,
            childIds: const <String>['4'],
          ),
          _axUnlabeledButtonNode(nodeId: '4', parentId: '3'),
          _axWrapperNode(
            nodeId: '5',
            name: over200,
            childIds: const <String>['6'],
          ),
          _axUnlabeledButtonNode(nodeId: '6', parentId: '5'),
        ];

        final found = findUnlabeledInteractiveControls(axNodes);
        expect(found, <Matcher>[
          _isUnlabeledControl(nodeId: '2', ancestorLabel: exact80),
          _isUnlabeledControl(nodeId: '4', ancestorLabel: '${'b' * 77}...'),
          _isUnlabeledControl(nodeId: '6', ancestorLabel: isNull),
        ]);
      },
    );

    test(
      'truncates without splitting UTF-16 surrogate pairs and emits valid JSON',
      () {
        final splitEmoji = '${'a' * 76}\u{1F680}xyz';
        final intactEmoji = '${'a' * 75}\u{1F680}wxyz';
        expect(splitEmoji.length, 81);
        expect(intactEmoji.length, 81);

        final axNodes = <Map<String, Object?>>[
          _axWrapperNode(
            nodeId: '1',
            name: splitEmoji,
            childIds: const <String>['2'],
          ),
          _axUnlabeledButtonNode(nodeId: '2', parentId: '1'),
          _axWrapperNode(
            nodeId: '3',
            name: intactEmoji,
            childIds: const <String>['4'],
          ),
          _axUnlabeledButtonNode(nodeId: '4', parentId: '3'),
        ];

        final found = findUnlabeledInteractiveControls(axNodes);
        expect(found, <Matcher>[
          _isUnlabeledControl(
            nodeId: '2',
            ancestorLabel: allOf(hasLength(79), equals('${'a' * 76}...')),
          ),
          _isUnlabeledControl(
            nodeId: '4',
            ancestorLabel: allOf(
              hasLength(80),
              equals('${'a' * 75}\u{1F680}...'),
            ),
          ),
        ]);

        final encoded = jsonEncode(
          found.map((UnlabeledInteractiveControl c) => c.toJson()).toList(),
        );
        expect(
          encoded,
          isNot(contains(RegExp(r'\\u[dD][89a-fA-F][0-9a-fA-F]{2}'))),
        );
        expect(jsonDecode(encoded), <Object?>[
          containsPair('ancestor_label', '${'a' * 76}...'),
          containsPair('ancestor_label', '${'a' * 75}\u{1F680}...'),
        ]);
      },
    );

    test(
      'skips ignored aria-hidden siblings when counting wrapper children',
      () {
        final axNodes = <Map<String, Object?>>[
          _axWrapperNode(
            nodeId: '10',
            name: 'Toggle theme',
            childIds: const <String>['11', '12', '13'],
          ),
          _axUnlabeledButtonNode(nodeId: '11', parentId: '10'),
          _axWrapperNode(
            nodeId: '12',
            parentId: '10',
            ignored: true,
            name: 'Hidden icon 1',
          ),
          _axWrapperNode(
            nodeId: '13',
            parentId: '10',
            ignored: true,
            name: 'Hidden icon 2',
          ),
        ];

        final found = findUnlabeledInteractiveControls(axNodes);
        expect(found, <Matcher>[
          _isUnlabeledControl(nodeId: '11', ancestorLabel: 'Toggle theme'),
        ]);
      },
    );

    test('counts parentId-only children when parent omits childIds', () {
      final axNodes = <Map<String, Object?>>[
        _axWrapperNode(nodeId: '20', name: 'Outer Tooltip'),
        _axWrapperNode(
          nodeId: '21',
          parentId: '20',
          name: 'Multi-control container',
        ),
        _axUnlabeledButtonNode(nodeId: '22', parentId: '21'),
        _axWrapperNode(nodeId: '23', parentId: '21', name: 'Sibling A'),
        _axWrapperNode(nodeId: '24', parentId: '21', name: 'Sibling B'),
        _axWrapperNode(nodeId: '30', name: 'Two-child wrapper'),
        _axUnlabeledButtonNode(nodeId: '31', parentId: '30'),
        _axWrapperNode(nodeId: '32', parentId: '30', name: 'Icon'),
      ];

      final found = findUnlabeledInteractiveControls(axNodes);
      expect(found, <Matcher>[
        _isUnlabeledControl(nodeId: '22', ancestorLabel: isNull),
        _isUnlabeledControl(nodeId: '31', ancestorLabel: 'Two-child wrapper'),
      ]);
    });
  });
}

TypeMatcher<UnlabeledInteractiveControl> _isUnlabeledControl({
  String? role,
  String? nodeId,
  Object? ancestorLabel,
}) {
  var matcher = isA<UnlabeledInteractiveControl>();
  if (role != null) {
    matcher = matcher.having(
      (UnlabeledInteractiveControl c) => c.role,
      'role',
      role,
    );
  }
  if (nodeId != null) {
    matcher = matcher.having(
      (UnlabeledInteractiveControl c) => c.nodeId,
      'nodeId',
      nodeId,
    );
  }
  if (ancestorLabel != null) {
    matcher = matcher.having(
      (UnlabeledInteractiveControl c) => c.ancestorLabel,
      'ancestorLabel',
      ancestorLabel,
    );
  }
  return matcher;
}

Map<String, Object?> _axWrapperNode({
  required String nodeId,
  String? parentId,
  String role = 'generic',
  bool ignored = false,
  required String name,
  List<String>? childIds,
}) => <String, Object?>{
  'nodeId': nodeId,
  'parentId': ?parentId,
  'ignored': ignored,
  'role': <String, Object?>{'value': role},
  'name': <String, Object?>{'value': name},
  'childIds': ?childIds,
};

Map<String, Object?> _axUnlabeledButtonNode({
  required String nodeId,
  required String parentId,
}) => <String, Object?>{
  'nodeId': nodeId,
  'parentId': parentId,
  'ignored': false,
  'role': <String, Object?>{'value': 'button'},
  'name': <String, Object?>{'value': ''},
  'properties': <Map<String, Object?>>[
    <String, Object?>{
      'name': 'focusable',
      'value': <String, Object?>{'value': true},
    },
  ],
};

List<AuditFinding> _classifyUnlabeledInteractive(
  List<UnlabeledInteractiveControl> controls,
) => classifyProbeFindings(
  flutterReady: true,
  detectedIframeUrl: null,
  followedIframe: false,
  runtime: const RuntimeFingerprint(
    hasFlutterView: true,
    hasCanvas: true,
    hasFlutterGlobal: true,
    hasFlutterConfiguration: true,
    renderer: 'skwasm',
    compileTarget: 'dart2wasm',
    hasCanvasKit: false,
    crossOriginIsolated: true,
    isSoftwareRenderer: false,
  ),
  coldBoot: const ColdBootMetrics(wireBytes: 500000, requestCount: 5),
  a11y: A11yProbeSummary(
    domSemanticsNodeCount: 20,
    axNonIgnoredNodeCount: 20,
    unlabeledInteractiveCount: controls.length,
    unlabeledInteractiveControls: controls,
  ),
);

void _registerRegressionTests() {
  test('effectiveChromeStartupTimeout floors cold launch budget at 30s', () {
    expect(
      effectiveChromeStartupTimeout(const Duration(seconds: 10)),
      const Duration(seconds: 30),
    );
    expect(
      effectiveChromeStartupTimeout(const Duration(seconds: 45)),
      const Duration(seconds: 45),
    );
  });

  test('effectiveFocusRasterSettle applies 150ms only for Skwasm MT on '
      'software WebGL', () {
    RuntimeFingerprint fp({required bool? skwasmMt, required bool software}) =>
        RuntimeFingerprint(
          hasFlutterView: true,
          hasCanvas: true,
          hasFlutterGlobal: true,
          hasFlutterConfiguration: false,
          renderer: skwasmMt == null ? 'canvaskit' : 'skwasm',
          compileTarget: skwasmMt == null ? 'dart2js' : 'dart2wasm',
          skwasmMultiThreaded: skwasmMt,
          hasCanvasKit: skwasmMt == null,
          crossOriginIsolated: skwasmMt == true,
          isSoftwareRenderer: software,
        );

    expect(
      effectiveFocusRasterSettle(fp(skwasmMt: true, software: true)),
      const Duration(milliseconds: 150),
    );
    expect(
      effectiveFocusRasterSettle(fp(skwasmMt: true, software: false)),
      Duration.zero,
    );
    expect(
      effectiveFocusRasterSettle(fp(skwasmMt: false, software: true)),
      Duration.zero,
    );
    expect(
      effectiveFocusRasterSettle(fp(skwasmMt: null, software: true)),
      Duration.zero,
    );
  });

  test('dedupeStutteredLabels collapses newline and space variants', () {
    final deduped = dedupeStutteredLabels(const <String>[
      'Bold (Ctrl+B)\nBold (Ctrl+B)',
      'Bold (Ctrl+B) Bold (Ctrl+B)',
      'Italic (Ctrl+I)   Italic (Ctrl+I)',
      'Unique Label',
    ]);
    expect(deduped, <String>[
      'Bold (Ctrl+B) Bold (Ctrl+B)',
      'Italic (Ctrl+I) Italic (Ctrl+I)',
    ]);
  });

  group(
    'CdpProbe SSRF & live regressions',
    timeout: const Timeout(Duration(seconds: 60)),
    skip: _hasLocalChrome() ? false : 'No local Chrome binary installed',
    () {
      late HttpServer mainServer;
      late HttpServer secretServer;
      var secretHits = 0;

      setUp(() async {
        secretHits = 0;
        secretServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen((HttpRequest req) {
            secretHits++;
            req.response
              ..headers.contentType = ContentType.html
              ..write('<html><body>TOP_SECRET_INTERNAL_DATA</body></html>')
              ..close();
          });
        mainServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen(
            (HttpRequest req) =>
                _handleRegressionRequest(req, secretServer.port),
          );
      });

      tearDown(() async {
        await mainServer.close(force: true);
        await secretServer.close(force: true);
      });

      Future<void> blockSecretPort(Uri uri) async {
        if (uri.port == secretServer.port) {
          throw SsrfBlockedException(uri, 'Blocked internal test port.');
        }
      }

      test('blocks HTTP 302 redirect and iframe SSRF via CDP Fetch', () async {
        await expectLater(
          () => CdpProbe.run(
            Uri.parse('http://127.0.0.1:${mainServer.port}/redirect-ssrf'),
            options: CdpProbeOptions(
              allowPrivateIps: true,
              uriValidator: blockSecretPort,
              timeout: const Duration(seconds: 15),
            ),
          ),
          throwsA(isA<SsrfBlockedException>()),
        );
        expect(secretHits, 0);

        final subframeReport = await CdpProbe.run(
          Uri.parse('http://127.0.0.1:${mainServer.port}/subframe-ssrf'),
          options: CdpProbeOptions(
            allowPrivateIps: true,
            followIframe: false,
            uriValidator: blockSecretPort,
            timeout: const Duration(seconds: 10),
          ),
        );
        expect(secretHits, 0);
        expect(subframeReport.flutterReady, isFalse);
      });

      test(
        'ignores decorative non-Flutter canvas on wrapper, parses Emscripten '
        '_skwasm_* exports, checks shadow aria-labelledby, and preserves '
        'boot timing order',
        () async {
          final report = await CdpProbe.run(
            Uri.parse('http://127.0.0.1:${mainServer.port}/wrapper-canvas'),
            options: const CdpProbeOptions(
              allowPrivateIps: true,
              a11yFocus: true,
              timeout: Duration(seconds: 20),
            ),
          );

          expect(report.followedIframe, isTrue);
          expect(
            report.detectedIframeUrl,
            'http://127.0.0.1:${mainServer.port}/flutter-app',
          );
          expect(report.flutterReady, isTrue);
          expect(report.runtime.skwasmMultiThreaded, isTrue);
          expect(report.runtime.skwasmIsWimp, isFalse);
          expect(report.coldBoot.canvasMountMs, isNotNull);
          expect(report.coldBoot.firstPostBootRafMs, isNotNull);
          expect(
            report.coldBoot.firstPostBootRafMs!,
            greaterThanOrEqualTo(report.coldBoot.canvasMountMs!),
          );
          expect(
            report.a11y.focusContrastSamples,
            isNot(
              contains(
                anyOf(
                  isA<FocusContrastSample>().having(
                    (FocusContrastSample s) => s.tag,
                    'tag',
                    'flutter-view',
                  ),
                  isA<FocusContrastSample>().having(
                    (FocusContrastSample s) => s.role,
                    'role',
                    isIn(const <String>['none', 'group']),
                  ),
                ),
              ),
            ),
          );
          expect(
            report.a11y.unlabeledInputs,
            everyElement(isNot(contains('shadow-inp'))),
          );
        },
      );

      test('detects custom-named *.dart.js readiness without window._flutter '
          'or flutterConfiguration globals', () async {
        final report = await CdpProbe.run(
          Uri.parse('http://127.0.0.1:${mainServer.port}/custom-dart-loader'),
          options: const CdpProbeOptions(
            allowPrivateIps: true,
            timeout: Duration(seconds: 15),
          ),
        );

        expect(report.flutterReady, isTrue);
        expect(report.runtime.hasFlutterGlobal, isFalse);
        expect(report.runtime.hasFlutterConfiguration, isFalse);
        expect(report.runtime.compileTarget, 'dart2js');
        expect(report.coldBoot.canvasMountMs, isNotNull);
        expect(
          report.coldBoot.topAssets,
          contains(
            isA<TopColdAsset>()
                .having(
                  (TopColdAsset a) => a.path,
                  'path',
                  '/app.custom.dart.js',
                )
                .having((TopColdAsset a) => a.category, 'category', 'app_code'),
          ),
        );
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .probeFlutterBootTimeout))),
        );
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

void _handleRegressionRequest(HttpRequest req, int secretPort) {
  final path = req.uri.path;
  if (path == '/redirect-ssrf') {
    req.response
      ..statusCode = HttpStatus.found
      ..headers.set('location', 'http://127.0.0.1:$secretPort/secret')
      ..close();
    return;
  }
  if (path == '/subframe-ssrf') {
    req.response
      ..headers.contentType = ContentType.html
      ..write(
        '<!doctype html><html><body> '
        '<iframe src="http://127.0.0.1:$secretPort/secret"></iframe> '
        '</body></html>',
      )
      ..close();
    return;
  }
  if (path == '/custom-dart-loader') {
    req.response
      ..headers.contentType = ContentType.html
      ..write(
        '<!doctype html><html><body> '
        '<script defer src="/app.custom.dart.js?v=1"></script> '
        '</body></html>',
      )
      ..close();
    return;
  }
  if (path == '/app.custom.dart.js') {
    req.response
      ..headers.set('content-type', 'application/javascript')
      ..write(
        'setTimeout(() => { '
        'const c = document.createElement("canvas"); '
        'c.width = 400; c.height = 300; '
        'document.body.appendChild(c); '
        '}, 80); // ${'x' * 1024}',
      )
      ..close();
    return;
  }
  if (path == '/wrapper-canvas') {
    req.response
      ..headers.contentType = ContentType.html
      ..write(
        '<!doctype html><html><body> '
        '<canvas class="constellation-dust" width="1400" height="800"></canvas> '
        '<iframe src="/flutter-app" width="1000" height="700"></iframe> '
        '</body></html>',
      )
      ..close();
    return;
  }
  _handleMockRequest(req);
}

void _handleMockRequest(HttpRequest request) {
  final path = request.uri.path;
  if (path == '/assets/fonts/Demo.ttf') {
    request.response
      ..headers.contentType = ContentType('font', 'ttf')
      ..headers.set('cache-control', 'no-store')
      ..add(List<int>.filled(512, 0x41))
      ..close();
    return;
  }
  if (path == '/cached-bundle.js') {
    final padding = '// ${'x' * 16384}\n';
    request.response
      ..headers.contentType = ContentType('text', 'javascript')
      ..headers.set('cache-control', 'public, max-age=31536000, immutable')
      ..write('${padding}window.__cachedBundleLoaded = true;')
      ..close();
    return;
  }
  if (path == '/wrapper') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockWrapperHtml)
      ..close();
    return;
  }
  if (path == '/trap') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockKeyboardTrapHtml)
      ..close();
    return;
  }
  if (path == '/reparent') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockReparentBlurHtml)
      ..close();
    return;
  }
  if (path == '/benign-dom-churn') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockBenignDomChurnHtml)
      ..close();
    return;
  }
  if (path == '/reparent-sync') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockSyncReparentHtml)
      ..close();
    return;
  }
  if (path == '/reparent-ancestor') {
    request.response
      ..headers.contentType = ContentType.html
      ..write(_mockAncestorReparentHtml)
      ..close();
    return;
  }
  request.response
    ..headers.contentType = ContentType.html
    ..headers.set(
      'content-security-policy',
      "default-src 'self' 'unsafe-inline'; img-src 'none'",
    )
    ..headers.set('cache-control', 'no-cache')
    ..write(_mockFlutterAppHtml)
    ..close();
}

const String _mockWrapperHtml = '''
<!doctype html>
<html>
  <head><title>Wrapper SPA</title></head>
  <body>
    <div id="root"></div>
    <script>
      setTimeout(() => {
        const iframe = document.createElement('iframe');
        iframe.src = '/flutter-app';
        iframe.style.width = '1000px';
        iframe.style.height = '700px';
        document.getElementById('root').appendChild(iframe);
      }, 40);
    </script>
  </body>
</html>
''';

const String _mockFlutterAppHtml = '''
<!doctype html>
<html>
  <head>
    <title>Mock Flutter App</title>
    <style>
      body { margin: 20px; background: #ffffff; }
      .btn {
        display: inline-block;
        width: 120px;
        height: 40px;
        margin: 12px;
        background: #ffffff;
        border: 1px solid #cccccc;
        outline: none;
      }
      #btn-high:focus {
        outline: 4px solid #000000;
        background: #1a73e8;
      }
      #btn-m3:focus {
        background: #e6e6e6;
      }
    </style>
  </head>
  <body>
    <script src="/cached-bundle.js"></script>
    <flutter-view tabindex="0">
      <canvas width="400" height="200"></canvas>
      <flt-semantics-placeholder
        id="sem-trigger"
        role="button"
        aria-label="Enable accessibility"
      ></flt-semantics-placeholder>
      <flt-semantics-host id="sem-host"></flt-semantics-host>
      <flt-glass-pane id="shadow-host"></flt-glass-pane>
      <flt-text-editing-host>
        <textarea
          style="position:fixed;left:-10000px;top:-10000px;width:1px;height:1px;"
        ></textarea>
      </flt-text-editing-host>
    </flutter-view>
    <script>
      window._flutter = { buildConfig: { engineRevision: 'testrev1' } };
      window._flutter_skwasmInstance = {
        _skwasm_isMultiThreaded: () => 1,
        _skwasm_isWimp: () => 0,
        HEAPU8: { byteLength: 4194304 },
      };
      const shadowRoot = document
        .getElementById('shadow-host')
        .attachShadow({ mode: 'open' });
      shadowRoot.innerHTML =
        '<span id="shadow-lbl">Shadow Search</span>' +
        '<input id="shadow-inp" type="text" aria-labelledby="shadow-lbl">';
      fetch('/assets/fonts/Demo.ttf', { cache: 'no-store' });
      fetch('/assets/fonts/Demo.ttf', { cache: 'no-store' });
      document.getElementById('sem-trigger').addEventListener('click', () => {
        const host = document.getElementById('sem-host');
        if (host.children.length > 0) return;
        host.innerHTML =
          '<flt-semantics role="menubar" style="display:block;width:1200px;height:700px">' +
          '  <flt-semantics role="main">' +
          '    <flt-semantics id="non-interactive" role="none" tabindex="0" ' +
          '      style="display:inline-block;width:40px;height:20px">x</flt-semantics>' +
          '    <flt-semantics id="btn-high" class="btn" role="button" ' +
          '      tabindex="0" aria-label="Save Document">Save</flt-semantics>' +
          '    <flt-semantics id="btn-m3" class="btn" role="button" ' +
          '      tabindex="0" aria-label="Bold (Ctrl+B)&#10;Bold (Ctrl+B)">Bold</flt-semantics>' +
          '    <flt-semantics id="btn-shift" class="btn" role="button" ' +
          '      tabindex="0" aria-label="Shift Button">Shift</flt-semantics>' +
          '    <input id="unlabeled-input" type="text">' +
          '  </flt-semantics>' +
          '</flt-semantics>';
        const shiftBtn = document.getElementById('btn-shift');
        let shiftCount = 0;
        shiftBtn.addEventListener('focus', () => {
          shiftCount += 1;
          shiftBtn.style.transform = 'translateY(' + (shiftCount * 40) + 'px)';
        });
      });
    </script>
  </body>
</html>
''';

const String _mockKeyboardTrapHtml = '''
<!doctype html>
<html>
  <body>
    <flutter-view><canvas width="200" height="100"></canvas></flutter-view>
    <button id="first">First</button>
    <textarea id="trapped-editor" aria-label="Editor"></textarea>
    <button id="last">Last</button>
    <script>
      const ed = document.getElementById('trapped-editor');
      ed.addEventListener('keydown', (e) => {
        if (e.key === 'Tab' || e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
        }
      });
    </script>
  </body>
</html>
''';

const String _mockReparentBlurHtml = '''
<!doctype html>
<html>
  <body>
    <flutter-view><canvas width="200" height="100"></canvas></flutter-view>
    <div id="holder">
      <button id="reparent-me" aria-label="Reparent Me">Go</button>
    </div>
    <button id="next-btn" aria-label="Next">Next</button>
    <script>
      const btn = document.getElementById('reparent-me');
      btn.addEventListener('focus', () => {
        setTimeout(() => {
          const holder = document.getElementById('holder');
          if (btn.isConnected && holder) {
            holder.removeChild(btn);
            const replacement = document.createElement('button');
            replacement.id = 'replaced';
            replacement.textContent = 'Replaced';
            holder.appendChild(replacement);
          }
        }, 10);
      }, { once: true });
    </script>
  </body>
</html>
''';

const String _mockBenignDomChurnHtml = '''
<!doctype html>
<html>
  <body>
    <flutter-view><canvas width="200" height="100"></canvas></flutter-view>
    <div id="live-status">tick 0</div>
    <div id="toast-host"><span id="toast">initial</span></div>
    <button id="first-btn" aria-label="First">First</button>
    <button id="last-btn" aria-label="Last">Last</button>
    <script>
      let tick = 0;
      const status = document.getElementById('live-status');
      const toastHost = document.getElementById('toast-host');
      const lastBtn = document.getElementById('last-btn');
      function churn() {
        tick += 1;
        status.textContent = 'tick ' + tick;
        lastBtn.textContent = 'Last ' + tick;
        const old = toastHost.firstChild;
        if (old) toastHost.removeChild(old);
        const next = document.createElement('span');
        next.textContent = 'toast ' + tick;
        toastHost.appendChild(next);
      }
      document.addEventListener('focusin', churn, true);
      setInterval(churn, 20);
    </script>
  </body>
</html>
''';

const String _mockSyncReparentHtml = '''
<!doctype html>
<html>
  <body>
    <flutter-view><canvas width="200" height="100"></canvas></flutter-view>
    <div id="holder-a">
      <button id="move-me" aria-label="Move Me">Move</button>
    </div>
    <div id="holder-b"></div>
    <script>
      const btn = document.getElementById('move-me');
      btn.addEventListener('focus', () => {
        setTimeout(() => {
          const b = document.getElementById('holder-b');
          if (btn.isConnected && b) {
            b.appendChild(btn);
          }
        }, 10);
      }, { once: true });
    </script>
  </body>
</html>
''';

const String _mockAncestorReparentHtml = '''
<!doctype html>
<html>
  <body>
    <flutter-view><canvas width="200" height="100"></canvas></flutter-view>
    <div id="holder-a">
      <div id="wrapper">
        <button id="nested-btn" aria-label="Nested">Nested</button>
      </div>
    </div>
    <div id="holder-b"></div>
    <script>
      const btn = document.getElementById('nested-btn');
      const wrapper = document.getElementById('wrapper');
      btn.addEventListener('focus', () => {
        setTimeout(() => {
          const b = document.getElementById('holder-b');
          if (wrapper.isConnected && b) {
            b.appendChild(wrapper);
          }
        }, 10);
      }, { once: true });
    </script>
  </body>
</html>
''';

/// Builds a minimal valid 8-bit RGB PNG with a solid color and configurable
/// PNG scanline filter type (0..4) for pure-Dart decoder unit tests.
Uint8List _buildSyntheticPng({
  required int width,
  required int height,
  required int r,
  required int g,
  required int b,
  int filterType = 0,
}) {
  final stride = width * 3;
  final raw = BytesBuilder(copy: false);
  for (var y = 0; y < height; y++) {
    raw.addByte(filterType);
    for (var x = 0; x < width; x++) {
      final prevLeft = x > 0;
      final prevUp = y > 0;
      raw
        ..addByte(_encodeFilterByte(filterType, r, prevLeft, prevUp))
        ..addByte(_encodeFilterByte(filterType, g, prevLeft, prevUp))
        ..addByte(_encodeFilterByte(filterType, b, prevLeft, prevUp));
    }
  }
  final idatData = Uint8List.fromList(zlib.encode(raw.takeBytes()));
  final ihdr = ByteData(13)
    ..setUint32(0, width)
    ..setUint32(4, height)
    ..setUint8(8, 8) // bit depth
    ..setUint8(9, 2) // RGB
    ..setUint8(10, 0)
    ..setUint8(11, 0)
    ..setUint8(12, 0);

  final out = BytesBuilder(copy: false)
    ..add(const <int>[137, 80, 78, 71, 13, 10, 26, 10])
    ..add(_pngChunk('IHDR', ihdr.buffer.asUint8List()))
    ..add(_pngChunk('IDAT', idatData))
    ..add(_pngChunk('IEND', Uint8List(0)));
  // Keep stride used cleanly for readability.
  assert(stride == width * 3);
  return out.takeBytes();
}

int _encodeFilterByte(int filter, int value, bool hasLeft, bool hasUp) {
  final left = hasLeft ? value : 0;
  final up = hasUp ? value : 0;
  final upLeft = (hasLeft && hasUp) ? value : 0;
  final predicted = switch (filter) {
    1 => left,
    2 => up,
    3 => (left + up) >> 1,
    4 => _testPaeth(left, up, upLeft),
    _ => 0,
  };
  return (value - predicted) & 0xFF;
}

int _testPaeth(int a, int b, int c) {
  final p = a + b - c;
  final pa = (p - a).abs();
  final pb = (p - b).abs();
  final pc = (p - c).abs();
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}

Uint8List _pngChunk(String type, Uint8List payload) {
  final lenBytes = ByteData(4)..setUint32(0, payload.length);
  final out = BytesBuilder(copy: false)
    ..add(lenBytes.buffer.asUint8List())
    ..add(ascii.encode(type))
    ..add(payload)
    ..add(const <int>[0, 0, 0, 0]); // CRC ignored by minimal decoder
  return out.takeBytes();
}
