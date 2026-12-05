part of 'cdp_probe.dart';

/// Configuration options for a Tier 1 [CdpProbe] execution.
final class const CdpProbeOptions({
  final int width = 1440,
  final int height = 900,
  final bool warm = false,
  final bool a11yFocus = false,
  final bool allowPrivateIps = false,
  final bool followIframe = true,
  final bool allowCrossOriginIframe = false,
  final String? chromeBinary,
  final bool? noProxyServer,
  final bool noSandbox = false,
  final List<String> extraChromeFlags = const <String>[],
  final Duration timeout = const Duration(seconds: 25),
  final DnsLookup? dnsLookup,

  /// Optional custom URI validator overriding [HttpFetcher.validateUri] for
  /// both pre-launch checks and CDP `Fetch` request interception.
  final Future<void> Function(Uri uri)? uriValidator,
});

/// Active Flutter web runtime and graphics capabilities observed in Chrome.
final class const RuntimeFingerprint({
  required final bool hasFlutterView,
  required final bool hasCanvas,
  required final bool hasFlutterGlobal,
  required final bool hasFlutterConfiguration,
  required final String renderer,
  required final String compileTarget,
  final bool? skwasmMultiThreaded,
  final bool? skwasmIsWimp,
  required final bool hasCanvasKit,
  required final bool crossOriginIsolated,
  final String? webglRenderer,
  final String? webglVendor,
  required final bool isSoftwareRenderer,
  final int? skwasmLinearHeapBytes,
  final String? engineRevision,
}) {
  /// Parses raw JS evaluation output into a guarded [RuntimeFingerprint].
  factory RuntimeFingerprint.fromRawMap(
    Map<Object?, Object?> raw, {
    List<String> loadedUrls = const <String>[],
  }) {
    final hasFlutterView = raw['hasFlutterView'] == true;
    final hasCanvas = raw['hasCanvas'] == true;
    final hasSkwasm = raw['hasSkwasmInstance'] == true;
    final hasCanvasKit = raw['hasCanvasKit'] == true;
    final webglRenderer = _asNonEmptyString(raw['webglRenderer']);
    final renderer = _classifyRenderer(
      hasSkwasm: hasSkwasm,
      hasCanvasKit: hasCanvasKit,
      hasFlutterView: hasFlutterView,
      hasCanvas: hasCanvas,
    );
    final compileTarget = _classifyCompileTarget(
      hasSkwasm: hasSkwasm,
      loadedUrls: loadedUrls,
    );

    return RuntimeFingerprint(
      hasFlutterView: hasFlutterView,
      hasCanvas: hasCanvas,
      hasFlutterGlobal: raw['hasFlutterGlobal'] == true,
      hasFlutterConfiguration: raw['hasFlutterConfiguration'] == true,
      renderer: renderer,
      compileTarget: compileTarget,
      skwasmMultiThreaded: _asBoolOrNull(raw['skwasmMultiThreaded']),
      skwasmIsWimp: _asBoolOrNull(raw['skwasmIsWimp']),
      hasCanvasKit: hasCanvasKit,
      crossOriginIsolated: raw['crossOriginIsolated'] == true,
      webglRenderer: webglRenderer,
      webglVendor: _asNonEmptyString(raw['webglVendor']),
      isSoftwareRenderer: _isSoftwareWebglRenderer(webglRenderer),
      skwasmLinearHeapBytes: _asIntOrNull(raw['skwasmLinearHeapBytes']),
      engineRevision: _asNonEmptyString(raw['engineRevision']),
    );
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'has_flutter_view': hasFlutterView,
    'has_canvas': hasCanvas,
    'has_flutter_global': hasFlutterGlobal,
    'has_flutter_configuration': hasFlutterConfiguration,
    'renderer': renderer,
    'compile_target': compileTarget,
    'skwasm_multi_threaded': ?skwasmMultiThreaded,
    'skwasm_is_wimp': ?skwasmIsWimp,
    'has_canvaskit': hasCanvasKit,
    'cross_origin_isolated': crossOriginIsolated,
    'webgl_renderer': ?webglRenderer,
    'webgl_vendor': ?webglVendor,
    'is_software_renderer': isSoftwareRenderer,
    'skwasm_linear_heap_bytes': ?skwasmLinearHeapBytes,
    'engine_revision': ?engineRevision,
  };

  static String _classifyRenderer({
    required bool hasSkwasm,
    required bool hasCanvasKit,
    required bool hasFlutterView,
    required bool hasCanvas,
  }) {
    if (hasSkwasm) return 'skwasm';
    if (hasCanvasKit) return 'canvaskit';
    if (hasFlutterView && !hasCanvas) return 'html';
    return 'unknown';
  }

  static String _classifyCompileTarget({
    required bool hasSkwasm,
    required List<String> loadedUrls,
  }) {
    if (hasSkwasm) return 'dart2wasm';
    var sawAppWasm = false;
    var sawMainDartJs = false;
    for (final raw in loadedUrls) {
      final path = (Uri.tryParse(raw)?.path ?? raw).toLowerCase();
      if (_isAppWasmPath(path)) sawAppWasm = true;
      if (_isMainDartJsPath(path)) sawMainDartJs = true;
    }
    if (sawAppWasm) return 'dart2wasm';
    if (sawMainDartJs) return 'dart2js';
    return 'unknown';
  }

  static final RegExp _mainDartJsPattern = RegExp(
    r'(?:^|/)[^/]+\.dart(?:\.[0-9a-f]{8,64})?\.js$',
    caseSensitive: false,
  );

  static bool _isAppWasmPath(String path) =>
      path.endsWith('.wasm') &&
      !path.contains('canvaskit') &&
      !path.contains('skwasm');

  static bool _isMainDartJsPath(String path) =>
      _mainDartJsPattern.hasMatch(path);
}

/// One large network transfer observed during cold boot.
final class const TopColdAsset({
  required final String url,
  required final String path,
  required final int wireBytes,
  required final String category,
  final String? mimeType,
  final double? percentOfColdBoot,
}) {
  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    'path': path,
    'wire_bytes': wireBytes,
    'category': category,
    'mime_type': ?mimeType,
    'percent_of_cold_boot': ?percentOfColdBoot,
  };
}

/// Cold-load network, mount timing, heap, and long-task measurements.
final class const ColdBootMetrics({
  required final int wireBytes,
  required final int requestCount,
  final int failedRequestCount = 0,
  final List<String> duplicateAssetUrls = const <String>[],
  final List<TopColdAsset> topAssets = const <TopColdAsset>[],
  final int? flutterViewMountMs,
  final int? canvasMountMs,
  final int? firstPostBootRafMs,
  final int? jsHeapUsedBytes,
  final int? skwasmLinearHeapBytes,
  final int longTaskCount = 0,
  final int totalLongTaskMs = 0,
  final int maxLongTaskMs = 0,
  final int consoleErrorCount = 0,
  final List<String> consoleErrors = const <String>[],
}) {
  Map<String, Object?> toJson() => <String, Object?>{
    'wire_bytes': wireBytes,
    'request_count': requestCount,
    'failed_request_count': failedRequestCount,
    if (duplicateAssetUrls.isNotEmpty)
      'duplicate_asset_urls': duplicateAssetUrls,
    if (topAssets.isNotEmpty)
      'top_assets': topAssets.map((TopColdAsset a) => a.toJson()).toList(),
    'flutter_view_mount_ms': ?flutterViewMountMs,
    'canvas_mount_ms': ?canvasMountMs,
    'first_post_boot_raf_ms': ?firstPostBootRafMs,
    'js_heap_used_bytes': ?jsHeapUsedBytes,
    'skwasm_linear_heap_bytes': ?skwasmLinearHeapBytes,
    'long_task_count': longTaskCount,
    'total_long_task_ms': totalLongTaskMs,
    'max_long_task_ms': maxLongTaskMs,
    'console_error_count': consoleErrorCount,
    if (consoleErrors.isNotEmpty)
      'console_errors': consoleErrors.take(10).toList(),
  };
}

/// Cold-vs-warm disk-cache comparison measured across two Chrome processes
/// sharing a temporary `--user-data-dir`.
final class const WarmReloadMetrics({
  required final int coldWireBytes,
  required final int warmWireBytes,
  required final int requestCount,
  required final int fromDiskCacheCount,
  final int fromMemoryCacheCount = 0,
  final int fromServiceWorkerCount = 0,
  required final int revalidated304Count,
  required final int uncachedNetworkCount,
  final bool entrypointDiskCachedWithMaxAge = false,
  final String? entrypointCacheControl,
  final int? flutterViewMountMs,
  final int? canvasMountMs,
  final int? firstPostBootRafMs,
}) {
  int get wireBytesSaved => coldWireBytes - warmWireBytes;

  double? get wireReductionPercent {
    if (coldWireBytes <= 0) return null;
    final pct = (wireBytesSaved / coldWireBytes) * 100.0;
    return (pct * 10).round() / 10.0;
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'cold_wire_bytes': coldWireBytes,
    'warm_wire_bytes': warmWireBytes,
    'wire_bytes_saved': wireBytesSaved,
    'wire_reduction_percent': ?wireReductionPercent,
    'request_count': requestCount,
    'from_disk_cache_count': fromDiskCacheCount,
    if (fromMemoryCacheCount > 0)
      'from_memory_cache_count': fromMemoryCacheCount,
    if (fromServiceWorkerCount > 0)
      'from_service_worker_count': fromServiceWorkerCount,
    'revalidated_304_count': revalidated304Count,
    'uncached_network_count': uncachedNetworkCount,
    if (entrypointDiskCachedWithMaxAge)
      'entrypoint_disk_cached_with_max_age': true,
    'entrypoint_cache_control': ?entrypointCacheControl,
    'flutter_view_mount_ms': ?flutterViewMountMs,
    'canvas_mount_ms': ?canvasMountMs,
    'first_post_boot_raf_ms': ?firstPostBootRafMs,
  };
}

/// Geometry of an `<input>` or `<textarea>` inside `<flt-text-editing-host>`.
final class const OffscreenImeInput({
  required final String tag,
  required final int x,
  required final int y,
  required final int width,
  required final int height,
  final bool isActive = false,
  final bool ariaHidden = false,
}) {
  bool get isOffscreen => x <= -1000 || y <= -1000;

  Map<String, Object?> toJson() => <String, Object?>{
    'tag': tag,
    'x': x,
    'y': y,
    'width': width,
    'height': height,
    'is_active': isActive,
    'aria_hidden': ariaHidden,
  };
}

/// One step recorded during real CDP keyboard traversal.
final class const KeyboardStep({
  required final String key,
  required final String tag,
  final String id = '',
  final String role = '',
  final String ariaLabel = '',
  required final bool isBody,
  final int x = 0,
  final int y = 0,
  final int silentReparentBlurCount = 0,
}) {
  /// Stable identity string for comparing focus movement across steps.
  String get targetKey => '$tag|$id|$role|$ariaLabel|$x,$y';

  String get displayLabel =>
      _formatElementLabel(tag: tag, id: id, role: role, ariaLabel: ariaLabel);

  Map<String, Object?> toJson() => <String, Object?>{
    'key': key,
    ..._elementMetaJson(tag: tag, id: id, role: role, ariaLabel: ariaLabel),
    'is_body': isBody,
    'silent_reparent_blur_count': silentReparentBlurCount,
  };
}

/// A focusable interactive Chrome AXNode missing an accessible name
/// (WCAG 4.1.2).
final class const UnlabeledInteractiveControl({
  required final String role,
  final String nodeId = '',
  final String? ancestorLabel,
}) {
  String get displayLabel => ancestorLabel != null
      ? 'role=$role (empty name; wrapped by "$ancestorLabel")'
      : 'role=$role (empty name)';

  Map<String, Object?> toJson() => <String, Object?>{
    'role': role,
    if (nodeId.isNotEmpty) 'node_id': nodeId,
    'ancestor_label': ?ancestorLabel,
  };
}

/// A focusable control smaller than WCAG 2.5.8's `24x24px` minimum hit target.
final class const SmallHitTarget({
  required final String tag,
  final String id = '',
  final String role = '',
  final String ariaLabel = '',
  required final int width,
  required final int height,
}) {
  String get displayLabel {
    final label = _formatElementLabel(
      tag: tag,
      id: id,
      role: role,
      ariaLabel: ariaLabel,
    );
    return '$label (${width}x${height}px)';
  }

  Map<String, Object?> toJson() => <String, Object?>{
    ..._elementMetaJson(tag: tag, id: id, role: role, ariaLabel: ariaLabel),
    'width': width,
    'height': height,
  };
}

/// WCAG 1.4.11 canvas focus-indicator contrast measurement for one control.
final class const FocusContrastSample({
  required final String tag,
  final String id = '',
  final String role = '',
  final String ariaLabel = '',
  final double? contrastRatio,
  final int changedPixelCount = 0,
  final bool skipped = false,
  final String? skipReason,
}) {
  bool get passesWcag1411 =>
      !skipped && contrastRatio != null && contrastRatio! >= 3.0;

  bool get isM3TenPercentCeiling =>
      !skipped &&
      contrastRatio != null &&
      contrastRatio! >= 1.06 &&
      contrastRatio! <= 1.35;

  String get displayLabel =>
      _formatElementLabel(tag: tag, id: id, role: role, ariaLabel: ariaLabel);

  Map<String, Object?> toJson() => <String, Object?>{
    ..._elementMetaJson(tag: tag, id: id, role: role, ariaLabel: ariaLabel),
    if (contrastRatio != null)
      'contrast_ratio': (contrastRatio! * 100).round() / 100.0,
    'changed_pixel_count': changedPixelCount,
    'passes_wcag_1_4_11': passesWcag1411,
    'skipped': skipped,
    'skip_reason': ?skipReason,
  };
}

/// Public accessibility, IME, keyboard, and optional focus-contrast summary.
final class const A11yProbeSummary({
  final bool semanticsPlaceholderFound = false,
  final bool semanticsActivated = false,
  final bool semanticsHostFound = false,
  final int domSemanticsNodeCount = 0,
  final int axTreeNodeCount = 0,
  final int axNonIgnoredNodeCount = 0,
  final List<String> presentStructuralRoles = const <String>[],
  final List<String> missingStructuralRoles = _structuralRoles,
  final List<String> stutteredLabels = const <String>[],
  final int unlabeledInputCount = 0,
  final List<String> unlabeledInputs = const <String>[],
  final int unlabeledInteractiveCount = 0,
  final List<UnlabeledInteractiveControl> unlabeledInteractiveControls =
      const <UnlabeledInteractiveControl>[],
  final int smallHitTargetCount = 0,
  final List<SmallHitTarget> smallHitTargets = const <SmallHitTarget>[],
  final bool hasRootWrappingMenubar = false,
  final List<OffscreenImeInput> offscreenImeInputs =
      const <OffscreenImeInput>[],
  final int focusableCount = 0,
  final List<KeyboardStep> keyboardSteps = const <KeyboardStep>[],
  final bool keyboardTrapDetected = false,
  final String? keyboardTrapElement,
  final int silentReparentBlurCount = 0,
  final List<String> silentReparentBlurs = const <String>[],
  final List<FocusContrastSample> focusContrastSamples =
      const <FocusContrastSample>[],
}) {
  bool get hasOffscreenImeTrap => offscreenImeInputs.isNotEmpty;

  Map<String, Object?> toJson() => <String, Object?>{
    'semantics_placeholder_found': semanticsPlaceholderFound,
    'semantics_activated': semanticsActivated,
    'semantics_host_found': semanticsHostFound,
    'dom_semantics_node_count': domSemanticsNodeCount,
    'ax_tree_node_count': axTreeNodeCount,
    'ax_non_ignored_node_count': axNonIgnoredNodeCount,
    'present_structural_roles': presentStructuralRoles,
    'missing_structural_roles': missingStructuralRoles,
    if (stutteredLabels.isNotEmpty)
      'stuttered_labels': stutteredLabels.take(10).toList(),
    'unlabeled_input_count': unlabeledInputCount,
    if (unlabeledInputs.isNotEmpty)
      'unlabeled_inputs': unlabeledInputs.take(10).toList(),
    'unlabeled_interactive_count': unlabeledInteractiveCount,
    if (unlabeledInteractiveControls.isNotEmpty)
      'unlabeled_interactive_controls': unlabeledInteractiveControls
          .take(10)
          .map((UnlabeledInteractiveControl c) => c.toJson())
          .toList(),
    'small_hit_target_count': smallHitTargetCount,
    if (smallHitTargets.isNotEmpty)
      'small_hit_targets': smallHitTargets
          .take(10)
          .map((SmallHitTarget t) => t.toJson())
          .toList(),
    'has_root_wrapping_menubar': hasRootWrappingMenubar,
    'has_offscreen_ime_trap': hasOffscreenImeTrap,
    if (offscreenImeInputs.isNotEmpty)
      'offscreen_ime_inputs': offscreenImeInputs
          .map((OffscreenImeInput e) => e.toJson())
          .toList(),
    'focusable_count': focusableCount,
    'keyboard_trap_detected': keyboardTrapDetected,
    'keyboard_trap_element': ?keyboardTrapElement,
    if (keyboardSteps.isNotEmpty)
      'keyboard_steps': keyboardSteps
          .map((KeyboardStep s) => s.toJson())
          .toList(),
    'silent_reparent_blur_count': silentReparentBlurCount,
    if (silentReparentBlurs.isNotEmpty)
      'silent_reparent_blurs': silentReparentBlurs.take(10).toList(),
    if (focusContrastSamples.isNotEmpty)
      'focus_contrast_samples': focusContrastSamples
          .map((FocusContrastSample s) => s.toJson())
          .toList(),
  };
}

/// Complete Tier 1 Chrome CDP runtime, boot-timing, and accessibility report.
final class const ProbeReport({
  required final String url,
  required final String finalUrl,
  final String? detectedIframeUrl,
  final List<String> detectedIframeUrls = const <String>[],
  final bool followedIframe = false,
  required final bool flutterReady,
  required final int viewportWidth,
  required final int viewportHeight,
  required final RuntimeFingerprint runtime,
  required final ColdBootMetrics coldBoot,
  final WarmReloadMetrics? warmReload,
  required final A11yProbeSummary a11y,
  required final List<AuditFinding> findings,
}) {
  bool get hasFailures => hasFindingSeverity(findings, .fail);

  bool get hasWarnings => hasFindingSeverity(findings, .warn);

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    if (finalUrl != url) 'final_url': finalUrl,
    'detected_iframe_url': ?detectedIframeUrl,
    if (detectedIframeUrls.length > 1)
      'detected_iframe_urls': detectedIframeUrls,
    'followed_iframe': followedIframe,
    'flutter_ready': flutterReady,
    'viewport': <String, int>{'width': viewportWidth, 'height': viewportHeight},
    'runtime': runtime.toJson(),
    'cold_boot': coldBoot.toJson(),
    'warm_reload': ?warmReload?.toJson(),
    'a11y': a11y.toJson(),
    'findings': findings.map((AuditFinding f) => f.toJson()).toList(),
    'summary': buildFindingsSummary(findings),
  };
}

String _formatElementLabel({
  required String tag,
  required String id,
  required String role,
  required String ariaLabel,
}) {
  final parts = <String>[
    if (id.isNotEmpty) '$tag#$id' else tag,
    if (role.isNotEmpty) 'role=$role',
    if (ariaLabel.isNotEmpty) '"$ariaLabel"',
  ];
  return parts.join(' ');
}

Map<String, Object?> _elementMetaJson({
  required String tag,
  required String id,
  required String role,
  required String ariaLabel,
}) => <String, Object?>{
  'tag': tag,
  if (id.isNotEmpty) 'id': id,
  if (role.isNotEmpty) 'role': role,
  if (ariaLabel.isNotEmpty) 'aria_label': ariaLabel,
};
