part of 'cdp_probe.dart';

/// Configuration options for a Tier 1 [CdpProbe] execution.
class CdpProbeOptions {
  const CdpProbeOptions({
    this.width = 1440,
    this.height = 900,
    this.warm = false,
    this.a11yFocus = false,
    this.allowPrivateIps = false,
    this.followIframe = true,
    this.allowCrossOriginIframe = false,
    this.chromeBinary,
    this.noProxyServer,
    this.noSandbox = false,
    this.extraChromeFlags = const <String>[],
    this.timeout = const Duration(seconds: 25),
    this.dnsLookup,
    this.uriValidator,
  });

  final int width;
  final int height;
  final bool warm;
  final bool a11yFocus;
  final bool allowPrivateIps;
  final bool followIframe;
  final bool allowCrossOriginIframe;
  final String? chromeBinary;
  final bool? noProxyServer;
  final bool noSandbox;
  final List<String> extraChromeFlags;
  final Duration timeout;
  final DnsLookup? dnsLookup;

  /// Optional custom URI validator overriding [HttpFetcher.validateUri] for
  /// both pre-launch checks and CDP `Fetch` request interception.
  final Future<void> Function(Uri uri)? uriValidator;
}

/// Active Flutter web runtime and graphics capabilities observed in Chrome.
class RuntimeFingerprint {
  const RuntimeFingerprint({
    required this.hasFlutterView,
    required this.hasCanvas,
    required this.hasFlutterGlobal,
    required this.hasFlutterConfiguration,
    required this.renderer,
    required this.compileTarget,
    this.skwasmMultiThreaded,
    this.skwasmIsWimp,
    required this.hasCanvasKit,
    required this.crossOriginIsolated,
    this.webglRenderer,
    this.webglVendor,
    required this.isSoftwareRenderer,
    this.skwasmLinearHeapBytes,
    this.engineRevision,
  });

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

  final bool hasFlutterView;
  final bool hasCanvas;
  final bool hasFlutterGlobal;
  final bool hasFlutterConfiguration;
  final String renderer;
  final String compileTarget;
  final bool? skwasmMultiThreaded;
  final bool? skwasmIsWimp;
  final bool hasCanvasKit;
  final bool crossOriginIsolated;
  final String? webglRenderer;
  final String? webglVendor;
  final bool isSoftwareRenderer;
  final int? skwasmLinearHeapBytes;
  final String? engineRevision;

  Map<String, Object?> toJson() => <String, Object?>{
    'has_flutter_view': hasFlutterView,
    'has_canvas': hasCanvas,
    'has_flutter_global': hasFlutterGlobal,
    'has_flutter_configuration': hasFlutterConfiguration,
    'renderer': renderer,
    'compile_target': compileTarget,
    if (skwasmMultiThreaded != null)
      'skwasm_multi_threaded': skwasmMultiThreaded,
    if (skwasmIsWimp != null) 'skwasm_is_wimp': skwasmIsWimp,
    'has_canvaskit': hasCanvasKit,
    'cross_origin_isolated': crossOriginIsolated,
    if (webglRenderer != null) 'webgl_renderer': webglRenderer,
    if (webglVendor != null) 'webgl_vendor': webglVendor,
    'is_software_renderer': isSoftwareRenderer,
    if (skwasmLinearHeapBytes != null)
      'skwasm_linear_heap_bytes': skwasmLinearHeapBytes,
    if (engineRevision != null) 'engine_revision': engineRevision,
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

  static bool _isAppWasmPath(String path) =>
      path.endsWith('.wasm') &&
      !path.contains('canvaskit') &&
      !path.contains('skwasm');

  static bool _isMainDartJsPath(String path) =>
      path.contains('main.dart') && path.endsWith('.js');
}

/// One large network transfer observed during cold boot.
class TopColdAsset {
  const TopColdAsset({
    required this.url,
    required this.path,
    required this.wireBytes,
    required this.category,
    this.mimeType,
    this.percentOfColdBoot,
  });

  final String url;
  final String path;
  final int wireBytes;
  final String category;
  final String? mimeType;
  final double? percentOfColdBoot;

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    'path': path,
    'wire_bytes': wireBytes,
    'category': category,
    if (mimeType != null) 'mime_type': mimeType,
    if (percentOfColdBoot != null) 'percent_of_cold_boot': percentOfColdBoot,
  };
}

/// Cold-load network, mount timing, heap, and long-task measurements.
class ColdBootMetrics {
  const ColdBootMetrics({
    required this.wireBytes,
    required this.requestCount,
    this.failedRequestCount = 0,
    this.duplicateAssetUrls = const <String>[],
    this.topAssets = const <TopColdAsset>[],
    this.flutterViewMountMs,
    this.canvasMountMs,
    this.firstPostBootRafMs,
    this.jsHeapUsedBytes,
    this.skwasmLinearHeapBytes,
    this.longTaskCount = 0,
    this.totalLongTaskMs = 0,
    this.maxLongTaskMs = 0,
    this.consoleErrorCount = 0,
    this.consoleErrors = const <String>[],
  });

  final int wireBytes;
  final int requestCount;
  final int failedRequestCount;
  final List<String> duplicateAssetUrls;
  final List<TopColdAsset> topAssets;
  final int? flutterViewMountMs;
  final int? canvasMountMs;
  final int? firstPostBootRafMs;
  final int? jsHeapUsedBytes;
  final int? skwasmLinearHeapBytes;
  final int longTaskCount;
  final int totalLongTaskMs;
  final int maxLongTaskMs;
  final int consoleErrorCount;
  final List<String> consoleErrors;

  Map<String, Object?> toJson() => <String, Object?>{
    'wire_bytes': wireBytes,
    'request_count': requestCount,
    'failed_request_count': failedRequestCount,
    if (duplicateAssetUrls.isNotEmpty)
      'duplicate_asset_urls': duplicateAssetUrls,
    if (topAssets.isNotEmpty)
      'top_assets': topAssets.map((TopColdAsset a) => a.toJson()).toList(),
    if (flutterViewMountMs != null) 'flutter_view_mount_ms': flutterViewMountMs,
    if (canvasMountMs != null) 'canvas_mount_ms': canvasMountMs,
    if (firstPostBootRafMs != null)
      'first_post_boot_raf_ms': firstPostBootRafMs,
    if (jsHeapUsedBytes != null) 'js_heap_used_bytes': jsHeapUsedBytes,
    if (skwasmLinearHeapBytes != null)
      'skwasm_linear_heap_bytes': skwasmLinearHeapBytes,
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
class WarmReloadMetrics {
  const WarmReloadMetrics({
    required this.coldWireBytes,
    required this.warmWireBytes,
    required this.requestCount,
    required this.fromDiskCacheCount,
    this.fromMemoryCacheCount = 0,
    this.fromServiceWorkerCount = 0,
    required this.revalidated304Count,
    required this.uncachedNetworkCount,
    this.entrypointDiskCachedWithMaxAge = false,
    this.entrypointCacheControl,
    this.flutterViewMountMs,
    this.canvasMountMs,
    this.firstPostBootRafMs,
  });

  final int coldWireBytes;
  final int warmWireBytes;
  final int requestCount;
  final int fromDiskCacheCount;
  final int fromMemoryCacheCount;
  final int fromServiceWorkerCount;
  final int revalidated304Count;
  final int uncachedNetworkCount;
  final bool entrypointDiskCachedWithMaxAge;
  final String? entrypointCacheControl;
  final int? flutterViewMountMs;
  final int? canvasMountMs;
  final int? firstPostBootRafMs;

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
    if (wireReductionPercent != null)
      'wire_reduction_percent': wireReductionPercent,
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
    if (entrypointCacheControl != null)
      'entrypoint_cache_control': entrypointCacheControl,
    if (flutterViewMountMs != null) 'flutter_view_mount_ms': flutterViewMountMs,
    if (canvasMountMs != null) 'canvas_mount_ms': canvasMountMs,
    if (firstPostBootRafMs != null)
      'first_post_boot_raf_ms': firstPostBootRafMs,
  };
}

/// Geometry of an `<input>` or `<textarea>` inside `<flt-text-editing-host>`.
class OffscreenImeInput {
  const OffscreenImeInput({
    required this.tag,
    required this.x,
    required this.y,
    required this.width,
    required this.height,
    this.isActive = false,
    this.ariaHidden = false,
  });

  final String tag;
  final int x;
  final int y;
  final int width;
  final int height;
  final bool isActive;
  final bool ariaHidden;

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
class KeyboardStep {
  const KeyboardStep({
    required this.key,
    required this.tag,
    this.id = '',
    this.role = '',
    this.ariaLabel = '',
    required this.isBody,
    this.x = 0,
    this.y = 0,
    this.silentReparentBlurCount = 0,
  });

  final String key;
  final String tag;
  final String id;
  final String role;
  final String ariaLabel;
  final bool isBody;
  final int x;
  final int y;
  final int silentReparentBlurCount;

  /// Stable identity string for comparing focus movement across steps.
  String get targetKey => '$tag|$id|$role|$ariaLabel|$x,$y';

  String get displayLabel {
    final parts = <String>[
      if (id.isNotEmpty) '$tag#$id' else tag,
      if (role.isNotEmpty) 'role=$role',
      if (ariaLabel.isNotEmpty) '"$ariaLabel"',
    ];
    return parts.join(' ');
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'key': key,
    'tag': tag,
    if (id.isNotEmpty) 'id': id,
    if (role.isNotEmpty) 'role': role,
    if (ariaLabel.isNotEmpty) 'aria_label': ariaLabel,
    'is_body': isBody,
    'silent_reparent_blur_count': silentReparentBlurCount,
  };
}

/// A focusable interactive Chrome AXNode missing an accessible name
/// (WCAG 4.1.2).
class UnlabeledInteractiveControl {
  const UnlabeledInteractiveControl({
    required this.role,
    this.nodeId = '',
    this.ancestorLabel,
  });

  final String role;
  final String nodeId;
  final String? ancestorLabel;

  String get displayLabel => ancestorLabel != null
      ? 'role=$role (empty name; wrapped by "$ancestorLabel")'
      : 'role=$role (empty name)';

  Map<String, Object?> toJson() => <String, Object?>{
    'role': role,
    if (nodeId.isNotEmpty) 'node_id': nodeId,
    if (ancestorLabel != null) 'ancestor_label': ancestorLabel,
  };
}

/// A focusable control smaller than WCAG 2.5.8's `24x24px` minimum hit target.
class SmallHitTarget {
  const SmallHitTarget({
    required this.tag,
    this.id = '',
    this.role = '',
    this.ariaLabel = '',
    required this.width,
    required this.height,
  });

  final String tag;
  final String id;
  final String role;
  final String ariaLabel;
  final int width;
  final int height;

  String get displayLabel {
    final parts = <String>[
      if (id.isNotEmpty) '$tag#$id' else tag,
      if (role.isNotEmpty) 'role=$role',
      if (ariaLabel.isNotEmpty) '"$ariaLabel"',
    ];
    return '${parts.join(' ')} (${width}x${height}px)';
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'tag': tag,
    if (id.isNotEmpty) 'id': id,
    if (role.isNotEmpty) 'role': role,
    if (ariaLabel.isNotEmpty) 'aria_label': ariaLabel,
    'width': width,
    'height': height,
  };
}

/// WCAG 1.4.11 canvas focus-indicator contrast measurement for one control.
class FocusContrastSample {
  const FocusContrastSample({
    required this.tag,
    this.id = '',
    this.role = '',
    this.ariaLabel = '',
    this.contrastRatio,
    this.changedPixelCount = 0,
    this.skipped = false,
    this.skipReason,
  });

  final String tag;
  final String id;
  final String role;
  final String ariaLabel;
  final double? contrastRatio;
  final int changedPixelCount;
  final bool skipped;
  final String? skipReason;

  bool get passesWcag1411 =>
      !skipped && contrastRatio != null && contrastRatio! >= 3.0;

  bool get isM3TenPercentCeiling =>
      !skipped &&
      contrastRatio != null &&
      contrastRatio! >= 1.06 &&
      contrastRatio! <= 1.35;

  String get displayLabel {
    final parts = <String>[
      if (id.isNotEmpty) '$tag#$id' else tag,
      if (role.isNotEmpty) 'role=$role',
      if (ariaLabel.isNotEmpty) '"$ariaLabel"',
    ];
    return parts.join(' ');
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'tag': tag,
    if (id.isNotEmpty) 'id': id,
    if (role.isNotEmpty) 'role': role,
    if (ariaLabel.isNotEmpty) 'aria_label': ariaLabel,
    if (contrastRatio != null)
      'contrast_ratio': (contrastRatio! * 100).round() / 100.0,
    'changed_pixel_count': changedPixelCount,
    'passes_wcag_1_4_11': passesWcag1411,
    'skipped': skipped,
    if (skipReason != null) 'skip_reason': skipReason,
  };
}

/// Public accessibility, IME, keyboard, and optional focus-contrast summary.
class A11yProbeSummary {
  const A11yProbeSummary({
    this.semanticsPlaceholderFound = false,
    this.semanticsActivated = false,
    this.semanticsHostFound = false,
    this.domSemanticsNodeCount = 0,
    this.axTreeNodeCount = 0,
    this.axNonIgnoredNodeCount = 0,
    this.presentStructuralRoles = const <String>[],
    this.missingStructuralRoles = _structuralRoles,
    this.stutteredLabels = const <String>[],
    this.unlabeledInputCount = 0,
    this.unlabeledInputs = const <String>[],
    this.unlabeledInteractiveCount = 0,
    this.unlabeledInteractiveControls = const <UnlabeledInteractiveControl>[],
    this.smallHitTargetCount = 0,
    this.smallHitTargets = const <SmallHitTarget>[],
    this.hasRootWrappingMenubar = false,
    this.offscreenImeInputs = const <OffscreenImeInput>[],
    this.focusableCount = 0,
    this.keyboardSteps = const <KeyboardStep>[],
    this.keyboardTrapDetected = false,
    this.keyboardTrapElement,
    this.silentReparentBlurCount = 0,
    this.silentReparentBlurs = const <String>[],
    this.focusContrastSamples = const <FocusContrastSample>[],
  });

  final bool semanticsPlaceholderFound;
  final bool semanticsActivated;
  final bool semanticsHostFound;
  final int domSemanticsNodeCount;
  final int axTreeNodeCount;
  final int axNonIgnoredNodeCount;
  final List<String> presentStructuralRoles;
  final List<String> missingStructuralRoles;
  final List<String> stutteredLabels;
  final int unlabeledInputCount;
  final List<String> unlabeledInputs;
  final int unlabeledInteractiveCount;
  final List<UnlabeledInteractiveControl> unlabeledInteractiveControls;
  final int smallHitTargetCount;
  final List<SmallHitTarget> smallHitTargets;
  final bool hasRootWrappingMenubar;
  final List<OffscreenImeInput> offscreenImeInputs;
  final int focusableCount;
  final List<KeyboardStep> keyboardSteps;
  final bool keyboardTrapDetected;
  final String? keyboardTrapElement;
  final int silentReparentBlurCount;
  final List<String> silentReparentBlurs;
  final List<FocusContrastSample> focusContrastSamples;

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
    if (keyboardTrapElement != null)
      'keyboard_trap_element': keyboardTrapElement,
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
class ProbeReport {
  const ProbeReport({
    required this.url,
    required this.finalUrl,
    this.detectedIframeUrl,
    this.detectedIframeUrls = const <String>[],
    this.followedIframe = false,
    required this.flutterReady,
    required this.viewportWidth,
    required this.viewportHeight,
    required this.runtime,
    required this.coldBoot,
    this.warmReload,
    required this.a11y,
    required this.findings,
  });

  final String url;
  final String finalUrl;
  final String? detectedIframeUrl;
  final List<String> detectedIframeUrls;
  final bool followedIframe;
  final bool flutterReady;
  final int viewportWidth;
  final int viewportHeight;
  final RuntimeFingerprint runtime;
  final ColdBootMetrics coldBoot;
  final WarmReloadMetrics? warmReload;
  final A11yProbeSummary a11y;
  final List<AuditFinding> findings;

  bool get hasFailures =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.fail);

  bool get hasWarnings =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.warn);

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    if (finalUrl != url) 'final_url': finalUrl,
    if (detectedIframeUrl != null) 'detected_iframe_url': detectedIframeUrl,
    if (detectedIframeUrls.length > 1)
      'detected_iframe_urls': detectedIframeUrls,
    'followed_iframe': followedIframe,
    'flutter_ready': flutterReady,
    'viewport': <String, int>{'width': viewportWidth, 'height': viewportHeight},
    'runtime': runtime.toJson(),
    'cold_boot': coldBoot.toJson(),
    if (warmReload != null) 'warm_reload': warmReload!.toJson(),
    'a11y': a11y.toJson(),
    'findings': findings.map((AuditFinding f) => f.toJson()).toList(),
    'summary': _buildSummary(),
  };

  Map<String, int> _buildSummary() {
    final app = _countActionableByOwner(FindingOwner.app);
    final platform = _countActionableByOwner(FindingOwner.platform);
    return <String, int>{
      'total_findings': findings.length,
      'actionable_findings': app + platform,
      'fail': _countSeverity(FindingSeverity.fail),
      'warn': _countSeverity(FindingSeverity.warn),
      'info': _countSeverity(FindingSeverity.info),
      'ok': _countSeverity(FindingSeverity.ok),
      'app_findings': app,
      'platform_findings': platform,
    };
  }

  int _countSeverity(FindingSeverity severity) =>
      findings.where((AuditFinding f) => f.severity == severity).length;

  int _countActionableByOwner(FindingOwner owner) => findings
      .where(
        (AuditFinding f) =>
            f.owner == owner && f.severity != FindingSeverity.ok,
      )
      .length;
}
