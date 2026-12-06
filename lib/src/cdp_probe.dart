import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'cdp_a11y_scripts.dart';
import 'chrome_cdp.dart';
import 'findings.dart';
import 'http_fetcher.dart';
import 'png_contrast.dart';
import 'url_checker.dart';

part 'cdp_probe_findings.dart';
part 'cdp_probe_models.dart';
part 'cdp_probe_parsers.dart';

const String _m3FocusUpstreamIssue =
    'https://github.com/flutter/flutter/issues/186044';
const String _reparentBlurUpstreamIssue =
    'https://github.com/flutter/flutter/pull/192963';

const List<String> _structuralRoles = <String>['heading', 'list', 'table'];

const Set<String> _interactiveAxRoles = <String>{
  'button',
  'link',
  'tab',
  'checkbox',
  'switch',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'radio',
  'slider',
  'combobox',
  'textbox',
  'searchbox',
  'spinbutton',
};

const Set<String> _wrapperAxRoles = <String>{'generic', 'none', 'group'};

const int _largeColdAssetMinBytes = 150 * 1024;
const int _largeColdAssetPctMinBytes = 64 * 1024;
const double _largeColdAssetMinPercent = 15.0;

final RegExp _imageUrlPattern = RegExp(
  r'\.(?:jpe?g|png|webp|avif|gif|svg|bmp|ico)(?:[?#]|$)',
  caseSensitive: false,
);
final RegExp _scriptUrlPattern = RegExp(
  r'\.(?:m?js)(?:[?#]|$)',
  caseSensitive: false,
);

const List<String> _ignoredIframeHints = <String>[
  'googletagmanager.com',
  'doubleclick.net',
  'facebook.com/tr',
  'youtube.com',
  'youtu.be',
  'vimeo.com',
];

final RegExp _softwareRendererPattern = RegExp(
  r'SwiftShader|llvmpipe|Software|Mesa OffScreen|Basic Render Driver',
  caseSensitive: false,
);

final RegExp _fontUrlPattern = RegExp(
  r'\.(?:ttf|otf|woff2?|eot)(?:[?#]|$)|fonts\.gstatic\.com',
  caseSensitive: false,
);

final RegExp _stutteredLabelPattern = RegExp(
  r'^(.{3,}?)(?:\s*[,;:\-|/]\s*|\s+)\1$',
  caseSensitive: false,
);

final RegExp _hasAsciiLetterPattern = RegExp('[a-zA-Z]');
final RegExp _whitespaceRunPattern = RegExp(r'\s+');

/// Minimum startup budget granted to cold headless Chrome launches so short
/// page-readiness timeouts do not starve browser startup on busy hosts.
const Duration _minChromeStartupTimeout = Duration(seconds: 30);

/// Returns the startup timeout for launching Chrome, floored at
/// [_minChromeStartupTimeout].
Duration effectiveChromeStartupTimeout(Duration timeout) =>
    timeout > _minChromeStartupTimeout ? timeout : _minChromeStartupTimeout;

/// Extra raster-worker settle delay before focus contrast screenshots when
/// multi-threaded Skwasm runs on a software WebGL backend (e.g. SwiftShader).
const Duration _skwasmSoftwareFocusSettle = Duration(milliseconds: 150);

/// Returns the settle delay before capturing focus contrast screenshots.
///
/// Multi-threaded Skwasm rasterizes asynchronously on a Web Worker, so under
/// software WebGL two main-thread `requestAnimationFrame` ticks can resolve
/// before the worker posts the updated `ImageBitmap`.
Duration effectiveFocusRasterSettle(RuntimeFingerprint runtime) =>
    runtime.skwasmMultiThreaded == true && runtime.isSoftwareRenderer
    ? _skwasmSoftwareFocusSettle
    : Duration.zero;

/// Tier 1 Chrome DevTools Protocol runtime, boot-timing, warm-cache, and
/// public accessibility/IME probe engine.
final class const CdpProbe({
  final CdpProbeOptions options = const CdpProbeOptions(),
}) {
  /// Runs a Tier 1 CDP probe against [url] with [options].
  ///
  /// Validates [url] against SSRF restrictions BEFORE launching Chrome.
  static Future<ProbeReport> run(
    Uri url, {
    CdpProbeOptions options = const CdpProbeOptions(),
  }) => CdpProbe(options: options).probe(url);

  /// Executes the configured probe against [url].
  Future<ProbeReport> probe(Uri url) => _probeInternal(
    requestedUrl: url,
    targetUrl: url,
    allowFollowIframe: options.followIframe,
    detectedIframeUrl: null,
    detectedIframeUrls: const <String>[],
    followedIframe: false,
  );

  Future<ProbeReport> _probeInternal({
    required Uri requestedUrl,
    required Uri targetUrl,
    required bool allowFollowIframe,
    required String? detectedIframeUrl,
    required List<String> detectedIframeUrls,
    required bool followedIframe,
  }) async {
    await _validateTargetUri(targetUrl);

    Directory? warmProfileDir;
    if (options.warm) {
      warmProfileDir = Directory.systemTemp.createTempSync(
        'flutter_web_audit_warm_',
      );
    }

    try {
      final coldResult = await _runColdPass(
        targetUrl: targetUrl,
        userDataDir: warmProfileDir,
        allowFollowIframe: allowFollowIframe,
      );

      final _ColdPassCompleted cold;
      switch (coldResult) {
        case _ColdPassRedirect(
          :final followIframeUri,
          :final detectedIframeUrls,
        ):
          return await _followResolvedIframe(
            requestedUrl: requestedUrl,
            followUri: followIframeUri,
            detectedIframeUrls: detectedIframeUrls,
            warmProfileDir: warmProfileDir,
          );
        case _ColdPassCompleted():
          cold = coldResult;
      }

      WarmReloadMetrics? warmMetrics;
      if (options.warm && warmProfileDir != null && cold.flutterReady) {
        final warmUri = _resolveNavigatedUri(cold.finalUrl, targetUrl);
        await _validateTargetUri(warmUri);
        warmMetrics = await _runWarmPass(
          targetUrl: warmUri,
          userDataDir: warmProfileDir,
          coldWireBytes: cold.coldBoot.wireBytes,
        );
      }

      final resolvedIframeUrl = detectedIframeUrl ?? cold.detectedIframeUrl;
      final resolvedIframeUrls = detectedIframeUrls.isNotEmpty
          ? detectedIframeUrls
          : cold.detectedIframeUrls;

      final findings = classifyProbeFindings(
        flutterReady: cold.flutterReady,
        detectedIframeUrl: resolvedIframeUrl,
        followedIframe: followedIframe,
        runtime: cold.runtime,
        coldBoot: cold.coldBoot,
        warmReload: warmMetrics,
        a11y: cold.a11y,
        a11yFocusRequested: options.a11yFocus,
        finalUrl: cold.finalUrl,
        landingServerHeader: cold.landingServerHeader,
      );

      return ProbeReport(
        url: requestedUrl.toString(),
        finalUrl: cold.finalUrl,
        detectedIframeUrl: resolvedIframeUrl,
        detectedIframeUrls: resolvedIframeUrls,
        followedIframe: followedIframe,
        flutterReady: cold.flutterReady,
        viewportWidth: options.width,
        viewportHeight: options.height,
        runtime: cold.runtime,
        coldBoot: cold.coldBoot,
        warmReload: warmMetrics,
        a11y: cold.a11y,
        findings: findings,
      );
    } finally {
      _safeDeleteDirectory(warmProfileDir);
    }
  }

  Future<ProbeReport> _followResolvedIframe({
    required Uri requestedUrl,
    required Uri followUri,
    required List<String> detectedIframeUrls,
    required Directory? warmProfileDir,
  }) async {
    _safeDeleteDirectory(warmProfileDir);
    return _probeInternal(
      requestedUrl: requestedUrl,
      targetUrl: followUri,
      allowFollowIframe: false,
      detectedIframeUrl: followUri.toString(),
      detectedIframeUrls: detectedIframeUrls,
      followedIframe: true,
    );
  }

  Future<void> _validateTargetUri(Uri uri) async {
    final custom = options.uriValidator;
    if (custom != null) {
      await custom(uri);
      return;
    }
    final fetcher = HttpFetcher(
      allowPrivateIps: options.allowPrivateIps,
      timeout: options.timeout,
      lookup: options.dnsLookup,
    );
    try {
      await fetcher.validateUri(uri);
    } finally {
      fetcher.close();
    }
  }

  bool get _shouldInterceptRequests =>
      !options.allowPrivateIps || options.uriValidator != null;

  void _rethrowIfTopLevelBlocked(ChromeCdpSession session) {
    final error = session.topLevelInterceptionError;
    if (error != null) {
      Error.throwWithStackTrace(error, StackTrace.current);
    }
  }

  ChromeLaunchOptions _buildLaunchOptions(
    Uri targetUrl, {
    Directory? userDataDir,
  }) {
    final bypassProxy = options.noProxyServer ?? _isLoopbackHost(targetUrl);
    return ChromeLaunchOptions(
      width: options.width,
      height: options.height,
      userDataDir: userDataDir,
      noProxyServer: bypassProxy,
      noSandbox: options.noSandbox,
      extraFlags: options.extraChromeFlags,
      chromeBinary: options.chromeBinary,
      startupTimeout: effectiveChromeStartupTimeout(options.timeout),
    );
  }

  Future<T> _withConfiguredSession<T>({
    required Uri targetUrl,
    required Directory? userDataDir,
    required Future<T> Function(ChromeCdpSession session) body,
  }) async {
    final session = await ChromeCdpSession.launch(
      options: _buildLaunchOptions(targetUrl, userDataDir: userDataDir),
    );
    try {
      if (_shouldInterceptRequests) {
        await session.enableRequestInterception(
          validateUri: _validateTargetUri,
        );
      }
      await session.addScriptToEvaluateOnNewDocument(coldBootMonitorScript);
      await session.navigate(targetUrl);
      return await body(session);
    } finally {
      await session.close();
    }
  }

  Future<_ColdPassResult> _runColdPass({
    required Uri targetUrl,
    required Directory? userDataDir,
    required bool allowFollowIframe,
  }) => _withConfiguredSession(
    targetUrl: targetUrl,
    userDataDir: userDataDir,
    body: (ChromeCdpSession session) => _collectColdPass(
      session,
      targetUrl: targetUrl,
      allowFollowIframe: allowFollowIframe,
    ),
  );

  Future<_ColdPassResult> _collectColdPass(
    ChromeCdpSession session, {
    required Uri targetUrl,
    required bool allowFollowIframe,
  }) async {
    final readiness = await _waitForReadiness(session, options.timeout);
    _rethrowIfTopLevelBlocked(session);

    final effectiveUri = _resolveNavigatedUri(readiness.href, targetUrl);
    if (effectiveUri != targetUrl) {
      await _validateTargetUri(effectiveUri);
    }

    final iframes = _extractCandidateIframes(readiness.iframes, effectiveUri);
    final detectedIframe = iframes.isNotEmpty ? iframes.first : null;
    final followUri = _pickFollowableIframe(
      allowFollowIframe: allowFollowIframe,
      allowCrossOriginIframe: options.allowCrossOriginIframe,
      hasFlutterView: readiness.hasFlutterView,
      flutterReady: readiness.ready,
      targetUrl: effectiveUri,
      detectedIframeUrl: detectedIframe,
    );
    if (followUri != null) {
      return _ColdPassRedirect(
        followIframeUri: followUri,
        detectedIframeUrls: iframes,
      );
    }

    final rawFp = await _evalMap(session, runtimeFingerprintScript);
    _rethrowIfTopLevelBlocked(session);
    final loadedUrls = session.requests
        .map((CdpNetworkRecord r) => r.url)
        .toList();
    final runtime = RuntimeFingerprint.fromRawMap(
      rawFp,
      loadedUrls: loadedUrls,
    );
    final perfMetrics = await _safePerformanceMetrics(session);
    final coldBoot = _buildColdBootMetrics(
      session: session,
      rawFp: rawFp,
      perfMetrics: perfMetrics,
      skwasmLinearHeapBytes: runtime.skwasmLinearHeapBytes,
    );
    final a11y = await _runA11yAudit(session, runtime: runtime);
    final href = _asNonEmptyString(rawFp['href']) ?? effectiveUri.toString();
    final landingServer = _extractLandingServerHeader(
      session.requests,
      effectiveUri,
    );

    return _ColdPassCompleted(
      finalUrl: href,
      landingServerHeader: landingServer,
      flutterReady: readiness.ready,
      detectedIframeUrl: readiness.hasFlutterView ? null : detectedIframe,
      detectedIframeUrls: readiness.hasFlutterView ? const <String>[] : iframes,
      runtime: runtime,
      coldBoot: coldBoot,
      a11y: a11y,
    );
  }

  Future<WarmReloadMetrics> _runWarmPass({
    required Uri targetUrl,
    required Directory userDataDir,
    required int coldWireBytes,
  }) => _withConfiguredSession(
    targetUrl: targetUrl,
    userDataDir: userDataDir,
    body: (ChromeCdpSession session) async {
      await _waitForReadiness(session, options.timeout);
      _rethrowIfTopLevelBlocked(session);
      final rawFp = await _evalMap(session, runtimeFingerprintScript);
      return _buildWarmReloadMetrics(
        coldWireBytes: coldWireBytes,
        requests: session.requests,
        rawFp: rawFp,
        targetUri: targetUrl,
      );
    },
  );

  Future<_ReadinessSnapshot> _waitForReadiness(
    ChromeCdpSession session,
    Duration timeout,
  ) async {
    final deadline = DateTime.now().add(timeout);
    final tracker = _ReadinessSettleTracker();
    var last = const _ReadinessSnapshot.empty();

    while (DateTime.now().isBefore(deadline)) {
      _rethrowIfTopLevelBlocked(session);
      last = await _pollReadinessOnce(session);
      _rethrowIfTopLevelBlocked(session);
      if (last.ready) {
        return _waitForPostBootRaf(session, last, deadline);
      }
      final settled = tracker.checkSettled(last);
      if (settled != null) return settled;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    return last;
  }

  Future<_ReadinessSnapshot> _waitForPostBootRaf(
    ChromeCdpSession session,
    _ReadinessSnapshot current,
    DateTime outerDeadline,
  ) async {
    if (current.firstPostBootRafMs != null) return current;
    final rafLimit = DateTime.now().add(const Duration(milliseconds: 1200));
    final limit = rafLimit.isBefore(outerDeadline) ? rafLimit : outerDeadline;
    var latest = current;
    while (DateTime.now().isBefore(limit)) {
      await Future<void>.delayed(const Duration(milliseconds: 80));
      latest = await _pollReadinessOnce(session);
      if (latest.firstPostBootRafMs != null) return latest;
    }
    return latest;
  }

  Future<_ReadinessSnapshot> _pollReadinessOnce(
    ChromeCdpSession session,
  ) async {
    try {
      final map = await _evalMap(session, readinessCheckScript);
      return _ReadinessSnapshot.fromMap(map);
    } catch (_) {
      return const _ReadinessSnapshot.empty();
    }
  }

  Future<A11yProbeSummary> _runA11yAudit(
    ChromeCdpSession session, {
    required RuntimeFingerprint runtime,
  }) async {
    await _safeEval(session, focusReparentTracerScript);
    final activation = await _activateSemantics(session);
    final axNodes = await _safeFullAxTree(session);
    final dom = await _evalMap(session, inspectDomA11yScript);
    final focusableCount = _asIntOrNull(dom['focusableCount']) ?? 0;

    final focusSamples = options.a11yFocus
        ? await _sampleFocusContrast(
            session,
            dom['focusableControls'],
            rasterSettle: effectiveFocusRasterSettle(runtime),
          )
        : const <FocusContrastSample>[];

    final keyboardSteps = await _runKeyboardTraversal(session);
    final trap = detectKeyboardTrap(
      keyboardSteps,
      focusableCount: focusableCount,
    );

    final rawSilentBlurs = await _safeEval(
      session,
      readSilentReparentBlursScript,
    );
    final silentBlurs = _extractSilentBlurs(rawSilentBlurs);

    return _assembleA11ySummary(
      activation: activation,
      axNodes: axNodes,
      dom: dom,
      keyboardSteps: keyboardSteps,
      trap: trap,
      silentBlurs: silentBlurs,
      focusSamples: focusSamples,
    );
  }

  Future<({bool placeholderFound, bool activated})> _activateSemantics(
    ChromeCdpSession session,
  ) async {
    final res = await _evalMap(session, activateSemanticsScript);
    final placeholderFound = res['placeholderFound'] == true;
    final clicked = res['clicked'] == true;
    var count = _asIntOrNull(res['semanticsCount']) ?? 0;

    if (clicked && count == 0) {
      final deadline = DateTime.now().add(const Duration(seconds: 2));
      while (DateTime.now().isBefore(deadline) && count == 0) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
        final raw = await _safeEval(session, countSemanticsNodesScript);
        count = _asIntOrNull(raw) ?? 0;
      }
    }
    return (
      placeholderFound: placeholderFound,
      activated: count > 0 || clicked,
    );
  }

  Future<List<KeyboardStep>> _runKeyboardTraversal(
    ChromeCdpSession session,
  ) async {
    final steps = <KeyboardStep>[];
    for (var i = 0; i < 8; i++) {
      await _dispatchAndRecordKey(
        session,
        steps,
        label: 'Tab',
        key: 'Tab',
        code: 'Tab',
        vk: 9,
      );
    }
    for (var i = 0; i < 2; i++) {
      await _dispatchAndRecordKey(
        session,
        steps,
        label: 'Shift+Tab',
        key: 'Tab',
        code: 'Tab',
        vk: 9,
        modifiers: 8,
      );
    }
    await _dispatchAndRecordKey(
      session,
      steps,
      label: 'Escape',
      key: 'Escape',
      code: 'Escape',
      vk: 27,
    );
    return steps;
  }

  Future<void> _dispatchAndRecordKey(
    ChromeCdpSession session,
    List<KeyboardStep> steps, {
    required String label,
    required String key,
    required String code,
    required int vk,
    int modifiers = 0,
  }) async {
    try {
      await session.dispatchKey(
        key: key,
        code: code,
        windowsVirtualKeyCode: vk,
        modifiers: modifiers,
      );
      await Future<void>.delayed(const Duration(milliseconds: 60));
      final snap = await _evalMap(session, activeElementSnapshotScript);
      steps.add(_keyboardStepFromMap(label, snap));
    } on Exception {
      // Ignore transient CDP input failures on closing targets.
    }
  }

  static Future<void> _settleRaster(Duration delay) async {
    if (delay > Duration.zero) {
      await Future<void>.delayed(delay);
    }
  }

  Future<List<FocusContrastSample>> _sampleFocusContrast(
    ChromeCdpSession session,
    Object? rawControls, {
    required Duration rasterSettle,
  }) async {
    final tabSamples = await _sampleFocusContrastViaTab(
      session,
      rasterSettle: rasterSettle,
    );
    if (tabSamples.isNotEmpty) {
      await _safeEval(session, focusResetScript);
      return tabSamples;
    }
    return _sampleFocusContrastViaDomFocus(
      session,
      rawControls,
      rasterSettle: rasterSettle,
    );
  }

  Future<List<FocusContrastSample>> _sampleFocusContrastViaTab(
    ChromeCdpSession session, {
    required Duration rasterSettle,
  }) async {
    await _safeEval(session, focusResetScript);
    final samples = <FocusContrastSample>[];
    final seenKeys = <String>{};
    var staleSteps = 0;
    var needsTab = true;

    for (var step = 0; step < 24 && samples.length < 12; step++) {
      if (needsTab) {
        await _dispatchTabKey(session);
      }
      final focused = await _evalMap(session, inspectTabFocusedControlScript);
      final targetKey = _asNonEmptyString(focused['targetKey']);
      if (focused['eligible'] != true ||
          targetKey == null ||
          !seenKeys.add(targetKey)) {
        staleSteps++;
        needsTab = true;
        if (staleSteps >= 6) break;
        continue;
      }
      staleSteps = 0;
      if (focused['shiftedOnFocus'] == true) {
        samples.add(_skippedFocusSample(focused, 'element_shifted_on_focus'));
        needsTab = true;
        continue;
      }
      final outcome = await _measureFocusedControlAndTabOff(
        session,
        focused,
        rasterSettle: rasterSettle,
      );
      samples.add(outcome.sample);
      needsTab = outcome.needsFreshTab;
    }
    return samples;
  }

  static FocusContrastSample _skippedFocusSample(
    Map<Object?, Object?> focused,
    String reason,
  ) => FocusContrastSample(
    tag: _asNonEmptyString(focused['tag']) ?? 'unknown',
    id: _asNonEmptyString(focused['id']) ?? '',
    role: _asNonEmptyString(focused['role']) ?? '',
    ariaLabel: _asNonEmptyString(focused['ariaLabel']) ?? '',
    skipped: true,
    skipReason: reason,
  );

  Future<void> _dispatchTabKey(ChromeCdpSession session) async {
    await _safeEval(session, snapshotPreFocusRectsScript);
    try {
      await session.dispatchKey(
        key: 'Tab',
        code: 'Tab',
        windowsVirtualKeyCode: 9,
      );
    } on Exception {
      // Ignore transient CDP input errors on closing targets.
    }
  }

  Future<({FocusContrastSample sample, bool needsFreshTab})>
  _measureFocusedControlAndTabOff(
    ChromeCdpSession session,
    Map<Object?, Object?> focused, {
    required Duration rasterSettle,
  }) async {
    final tag = _asNonEmptyString(focused['tag']) ?? 'unknown';
    final id = _asNonEmptyString(focused['id']) ?? '';
    final role = _asNonEmptyString(focused['role']) ?? '';
    final ariaLabel = _asNonEmptyString(focused['ariaLabel']) ?? '';
    final clip = _buildClampedClip(focused);
    if (clip == null) {
      return (
        sample: FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'outside_viewport',
        ),
        needsFreshTab: true,
      );
    }
    try {
      await _settleRaster(rasterSettle);
      final focusedPng = await session.captureScreenshot(clip: clip);
      await _dispatchTabKey(session);
      final unfocus = await _verifyUnfocusedAfterTab(session, focused, clip);
      if (!unfocus.ok) {
        return (
          sample: FocusContrastSample(
            tag: tag,
            id: id,
            role: role,
            ariaLabel: ariaLabel,
            skipped: true,
            skipReason: unfocus.skipReason,
          ),
          needsFreshTab: unfocus.usedBlur,
        );
      }
      await _settleRaster(rasterSettle);
      final unfocusedPng = await session.captureScreenshot(clip: clip);
      final diff = computePngFocusContrast(unfocusedPng, focusedPng);
      if (diff == null) {
        return (
          sample: FocusContrastSample(
            tag: tag,
            id: id,
            role: role,
            ariaLabel: ariaLabel,
            skipped: true,
            skipReason: 'png_decode_unavailable',
          ),
          needsFreshTab: unfocus.usedBlur,
        );
      }
      return (
        sample: FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          contrastRatio: diff.contrastRatio,
          changedPixelCount: diff.changedPixels,
        ),
        needsFreshTab: unfocus.usedBlur,
      );
    } catch (e) {
      return (
        sample: FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'capture_error: $e',
        ),
        needsFreshTab: true,
      );
    }
  }

  Future<({bool ok, bool usedBlur, String? skipReason})>
  _verifyUnfocusedAfterTab(
    ChromeCdpSession session,
    Map<Object?, Object?> focused,
    Map<String, Object?> clip,
  ) async {
    var state = await _evalVerifyUnfocused(
      session,
      focused,
      clip,
      forceBlur: false,
    );
    var usedBlur = false;
    if (state['valid'] == true &&
        (state['stillFocused'] == true || state['overlapsActive'] == true)) {
      usedBlur = true;
      state = await _evalVerifyUnfocused(
        session,
        focused,
        clip,
        forceBlur: true,
      );
    }
    if (state['valid'] != true || state['shifted'] == true) {
      return (
        ok: false,
        usedBlur: usedBlur,
        skipReason: 'element_shifted_on_focus',
      );
    }
    return (ok: true, usedBlur: usedBlur, skipReason: null);
  }

  Future<Map<Object?, Object?>> _evalVerifyUnfocused(
    ChromeCdpSession session,
    Map<Object?, Object?> focused,
    Map<String, Object?> clip, {
    required bool forceBlur,
  }) => _evalMap(
    session,
    buildVerifyUnfocusedClipScript(
      beforeX: _asDouble(focused['x']),
      beforeY: _asDouble(focused['y']),
      beforeWidth: _asDouble(focused['width']),
      beforeHeight: _asDouble(focused['height']),
      beforeScrollX: _asDouble(focused['scrollX']),
      beforeScrollY: _asDouble(focused['scrollY']),
      clipX: _asDouble(clip['x']),
      clipY: _asDouble(clip['y']),
      clipWidth: _asDouble(clip['width']),
      clipHeight: _asDouble(clip['height']),
      forceBlur: forceBlur,
    ),
  );

  Future<List<FocusContrastSample>> _sampleFocusContrastViaDomFocus(
    ChromeCdpSession session,
    Object? rawControls, {
    required Duration rasterSettle,
  }) async {
    if (rawControls is! List<Object?> || rawControls.isEmpty) {
      return const <FocusContrastSample>[];
    }
    final samples = <FocusContrastSample>[];
    for (final raw in rawControls.take(12).whereType<Map<Object?, Object?>>()) {
      samples.add(
        await _sampleSingleFocusControl(
          session,
          raw,
          rasterSettle: rasterSettle,
        ),
      );
    }
    await _safeEval(session, focusResetScript);
    return samples;
  }

  Future<FocusContrastSample> _sampleSingleFocusControl(
    ChromeCdpSession session,
    Map<Object?, Object?> control, {
    required Duration rasterSettle,
  }) async {
    final index = _asIntOrNull(control['index']) ?? -1;
    final tag = _asNonEmptyString(control['tag']) ?? 'unknown';
    final id = _asNonEmptyString(control['id']) ?? '';
    final role = _asNonEmptyString(control['role']) ?? '';
    final ariaLabel = _asNonEmptyString(control['ariaLabel']) ?? '';

    try {
      await _safeEval(session, focusResetScript);
      final prep = await _evalMap(
        session,
        buildPrepareFocusSampleScript(index),
      );
      if (prep['valid'] != true) {
        return FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'element_disconnected',
        );
      }

      final clip = _buildClampedClip(prep);
      if (clip == null) {
        return FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'outside_viewport',
        );
      }

      await _settleRaster(rasterSettle);
      final beforePng = await session.captureScreenshot(clip: clip);
      final afterState = await _evalMap(
        session,
        buildFocusAndVerifyShiftScript(
          index,
          beforeX: _asDouble(prep['x']),
          beforeY: _asDouble(prep['y']),
          beforeWidth: _asDouble(prep['width']),
          beforeHeight: _asDouble(prep['height']),
          beforeScrollX: _asDouble(prep['scrollX']),
          beforeScrollY: _asDouble(prep['scrollY']),
        ),
      );
      if (afterState['valid'] != true || afterState['shifted'] == true) {
        return FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'element_shifted_on_focus',
        );
      }

      await _settleRaster(rasterSettle);
      final afterPng = await session.captureScreenshot(clip: clip);
      // Pure-Dart PNG decode avoids injecting `data:` images into the page,
      // preventing strict `img-src` CSP errors.
      final diff = computePngFocusContrast(beforePng, afterPng);
      if (diff == null) {
        return FocusContrastSample(
          tag: tag,
          id: id,
          role: role,
          ariaLabel: ariaLabel,
          skipped: true,
          skipReason: 'png_decode_unavailable',
        );
      }

      return FocusContrastSample(
        tag: tag,
        id: id,
        role: role,
        ariaLabel: ariaLabel,
        contrastRatio: diff.contrastRatio,
        changedPixelCount: diff.changedPixels,
      );
    } catch (e) {
      return FocusContrastSample(
        tag: tag,
        id: id,
        role: role,
        ariaLabel: ariaLabel,
        skipped: true,
        skipReason: 'capture_error: $e',
      );
    }
  }
}
