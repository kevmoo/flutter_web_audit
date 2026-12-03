import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'cdp_a11y_scripts.dart';
import 'chrome_cdp.dart';
import 'findings.dart';
import 'http_fetcher.dart';
import 'url_checker.dart';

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
      isSoftwareRenderer: CdpProbe.isSoftwareWebglRenderer(webglRenderer),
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

/// Tier 1 Chrome DevTools Protocol runtime, boot-timing, warm-cache, and
/// public accessibility/IME probe engine.
class CdpProbe {
  const CdpProbe({this.options = const CdpProbeOptions()});

  final CdpProbeOptions options;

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
      final cold = await _runColdPass(
        targetUrl: targetUrl,
        userDataDir: warmProfileDir,
        allowFollowIframe: allowFollowIframe,
      );

      final followUri = cold.followIframeUri;
      if (followUri != null) {
        return await _followResolvedIframe(
          requestedUrl: requestedUrl,
          followUri: followUri,
          detectedIframeUrls: cold.detectedIframeUrls,
          warmProfileDir: warmProfileDir,
        );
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

      final findings = classifyFindings(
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

  /// Minimum startup budget granted to cold headless Chrome launches so short
  /// page-readiness timeouts do not starve browser startup on busy hosts.
  static const Duration minChromeStartupTimeout = Duration(seconds: 30);

  /// Returns the startup timeout for launching Chrome, floored at
  /// [minChromeStartupTimeout].
  static Duration effectiveChromeStartupTimeout(Duration timeout) =>
      timeout > minChromeStartupTimeout ? timeout : minChromeStartupTimeout;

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

  Future<_ColdPassResult> _runColdPass({
    required Uri targetUrl,
    required Directory? userDataDir,
    required bool allowFollowIframe,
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
        return _ColdPassResult.redirect(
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
      final a11y = await _runA11yAudit(session);
      final href = _asNonEmptyString(rawFp['href']) ?? effectiveUri.toString();
      final landingServer = _extractLandingServerHeader(
        session.requests,
        effectiveUri,
      );

      return _ColdPassResult(
        finalUrl: href,
        landingServerHeader: landingServer,
        flutterReady: readiness.ready,
        detectedIframeUrl: readiness.hasFlutterView ? null : detectedIframe,
        detectedIframeUrls: readiness.hasFlutterView
            ? const <String>[]
            : iframes,
        runtime: runtime,
        coldBoot: coldBoot,
        a11y: a11y,
      );
    } finally {
      await session.close();
    }
  }

  Future<WarmReloadMetrics> _runWarmPass({
    required Uri targetUrl,
    required Directory userDataDir,
    required int coldWireBytes,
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
      await _waitForReadiness(session, options.timeout);
      _rethrowIfTopLevelBlocked(session);
      final rawFp = await _evalMap(session, runtimeFingerprintScript);
      return _buildWarmReloadMetrics(
        coldWireBytes: coldWireBytes,
        requests: session.requests,
        rawFp: rawFp,
        targetUri: targetUrl,
      );
    } finally {
      await session.close();
    }
  }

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

  Future<A11yProbeSummary> _runA11yAudit(ChromeCdpSession session) async {
    await _safeEval(session, focusReparentTracerScript);
    final activation = await _activateSemantics(session);
    final axNodes = await _safeFullAxTree(session);
    final dom = await _evalMap(session, inspectDomA11yScript);
    final focusableCount = _asIntOrNull(dom['focusableCount']) ?? 0;

    final focusSamples = options.a11yFocus
        ? await _sampleFocusContrast(session, dom['focusableControls'])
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

  Future<List<FocusContrastSample>> _sampleFocusContrast(
    ChromeCdpSession session,
    Object? rawControls,
  ) async {
    final tabSamples = await _sampleFocusContrastViaTab(session);
    if (tabSamples.isNotEmpty) {
      await _safeEval(session, focusResetScript);
      return tabSamples;
    }
    return _sampleFocusContrastViaDomFocus(session, rawControls);
  }

  Future<List<FocusContrastSample>> _sampleFocusContrastViaTab(
    ChromeCdpSession session,
  ) async {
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
      final outcome = await _measureFocusedControlAndTabOff(session, focused);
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
    Map<Object?, Object?> focused,
  ) async {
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
    Object? rawControls,
  ) async {
    if (rawControls is! List<Object?> || rawControls.isEmpty) {
      return const <FocusContrastSample>[];
    }
    final samples = <FocusContrastSample>[];
    for (final raw in rawControls.take(12).whereType<Map<Object?, Object?>>()) {
      samples.add(await _sampleSingleFocusControl(session, raw));
    }
    await _safeEval(session, focusResetScript);
    return samples;
  }

  Future<FocusContrastSample> _sampleSingleFocusControl(
    ChromeCdpSession session,
    Map<Object?, Object?> control,
  ) async {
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

  /// Classifies Tier 1 probe observations into owner-attributed findings.
  static List<AuditFinding> classifyFindings({
    required bool flutterReady,
    required String? detectedIframeUrl,
    required bool followedIframe,
    required RuntimeFingerprint runtime,
    required ColdBootMetrics coldBoot,
    WarmReloadMetrics? warmReload,
    required A11yProbeSummary a11y,
    bool a11yFocusRequested = false,
    String? finalUrl,
    String? landingServerHeader,
  }) {
    final findings = <AuditFinding>[];
    final isGitHubPages = _isGitHubPagesTarget(
      finalUrl: finalUrl,
      serverHeader: landingServerHeader,
    );
    _addWrapperFindings(detectedIframeUrl, followedIframe, findings);
    _addBootFindings(
      flutterReady: flutterReady,
      detectedIframeUrl: detectedIframeUrl,
      followedIframe: followedIframe,
      runtime: runtime,
      coldBoot: coldBoot,
      findings: findings,
    );
    _addRuntimeAndNetworkFindings(
      runtime,
      coldBoot,
      findings,
      isGitHubPages: isGitHubPages,
    );
    if (warmReload != null) {
      _addWarmReloadFindings(warmReload, findings);
    }
    _addA11yTreeFindings(a11y, findings);
    _addImeAndKeyboardFindings(a11y, findings);
    _addA11yFocusFindings(
      a11y,
      a11yFocusRequested: a11yFocusRequested,
      findings: findings,
    );
    return findings;
  }

  static bool _isGitHubPagesTarget({String? finalUrl, String? serverHeader}) {
    final headers = <String, String>{'server': ?serverHeader};
    final uri = finalUrl != null ? Uri.tryParse(finalUrl) : null;
    return detectHostPlatform(headers, uri: uri) == HostPlatform.githubPages;
  }

  static void _addWrapperFindings(
    String? detectedIframeUrl,
    bool followedIframe,
    List<AuditFinding> findings,
  ) {
    if (detectedIframeUrl == null) return;
    findings.add(
      AuditFinding(
        id: 'PR-WR-01',
        severity: FindingSeverity.info,
        owner: FindingOwner.app,
        category: 'wrapper',
        title: followedIframe
            ? 'Resolved and probed embedded Flutter iframe'
            : 'Embedded iframe detected without top-level Flutter view',
        detail: followedIframe
            ? 'Top-level page lacked <flutter-view>; automatically followed '
                  'same-origin iframe $detectedIframeUrl.'
            : 'Top-level page lacked <flutter-view>; detected mounted iframe '
                  '$detectedIframeUrl.',
        remediation: followedIframe
            ? null
            : 'Run flutter_web_audit directly against $detectedIframeUrl to '
                  'audit the embedded application.',
      ),
    );
  }

  static void _addBootFindings({
    required bool flutterReady,
    required String? detectedIframeUrl,
    required bool followedIframe,
    required RuntimeFingerprint runtime,
    required ColdBootMetrics coldBoot,
    required List<AuditFinding> findings,
  }) {
    if (!flutterReady && (detectedIframeUrl == null || followedIframe)) {
      findings.add(
        const AuditFinding(
          id: 'PR-BOOT-01',
          severity: FindingSeverity.fail,
          owner: FindingOwner.app,
          category: 'boot',
          title: 'Flutter view did not mount before timeout',
          detail:
              'Neither <flutter-view>, <flt-glass-pane>, '
              '<flt-semantics-placeholder>, nor <canvas> appeared within the '
              'probe timeout.',
          remediation:
              'Check browser console errors, network failures, and bootstrap '
              'scripts on the target URL.',
        ),
      );
    }

    _addLongTaskOrSoftwareFinding(runtime, coldBoot, findings);

    if (coldBoot.consoleErrorCount > 0) {
      findings.add(
        AuditFinding(
          id: 'PR-BOOT-04',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'runtime',
          title: 'Console errors during cold boot',
          detail:
              '${coldBoot.consoleErrorCount} console/uncaught error(s) '
              'observed (first: ${coldBoot.consoleErrors.first}).',
          remediation:
              'Inspect runtime console exceptions and missing resources.',
        ),
      );
    }

    if (coldBoot.failedRequestCount > 0) {
      findings.add(
        AuditFinding(
          id: 'PR-BOOT-05',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'network',
          title: 'Failed network requests during cold boot',
          detail:
              '${coldBoot.failedRequestCount} network request(s) failed '
              'during initial page load.',
          remediation:
              'Fix missing assets, CORS errors, or broken subresource URLs.',
        ),
      );
    }
  }

  static void _addLongTaskOrSoftwareFinding(
    RuntimeFingerprint runtime,
    ColdBootMetrics coldBoot,
    List<AuditFinding> findings,
  ) {
    if (runtime.isSoftwareRenderer) {
      final taskNote = coldBoot.longTaskCount > 0
          ? ' Suppressed ${coldBoot.longTaskCount} long task(s) '
                '(max ${coldBoot.maxLongTaskMs}ms, '
                'total ${coldBoot.totalLongTaskMs}ms).'
          : '';
      findings.add(
        AuditFinding(
          id: 'PR-BOOT-03',
          severity: FindingSeverity.info,
          owner: FindingOwner.platform,
          category: 'runtime',
          title:
              'Software WebGL renderer active; long-task warnings suppressed',
          detail:
              'WebGL2 renderer "${runtime.webglRenderer}" is a software '
              'rasterizer; headless stalls are not blamed on the '
              'application.$taskNote',
        ),
      );
      return;
    }

    if (coldBoot.longTaskCount == 0) return;
    final severe =
        coldBoot.maxLongTaskMs >= 200 || coldBoot.totalLongTaskMs >= 500;
    findings.add(
      AuditFinding(
        id: 'PR-BOOT-02',
        severity: severe ? FindingSeverity.warn : FindingSeverity.info,
        owner: FindingOwner.app,
        category: 'performance',
        title: 'Main-thread long tasks (>50ms) during cold boot',
        detail:
            'Observed ${coldBoot.longTaskCount} long task(s) totaling '
            '${coldBoot.totalLongTaskMs}ms (max ${coldBoot.maxLongTaskMs}ms).',
        remediation:
            'Defer heavy initialization, asset parsing, or synchronous layout '
            'work past the first rendered frame.',
      ),
    );
  }

  static void _addRuntimeAndNetworkFindings(
    RuntimeFingerprint runtime,
    ColdBootMetrics coldBoot,
    List<AuditFinding> findings, {
    bool isGitHubPages = false,
  }) {
    if (runtime.renderer == 'skwasm' && !runtime.crossOriginIsolated) {
      findings.add(
        AuditFinding(
          id: 'PR-RT-01',
          severity: FindingSeverity.warn,
          owner: isGitHubPages ? FindingOwner.platform : FindingOwner.app,
          category: 'runtime',
          title: 'Skwasm running single-threaded (not crossOriginIsolated)',
          detail:
              'window.crossOriginIsolated is false; Skwasm cannot spawn '
              'SharedArrayBuffer render workers'
              '${isGitHubPages ? ' (GitHub Pages forbids custom COOP/COEP '
                        'headers).' : '.'}',
          remediation: isGitHubPages
              ? 'GitHub Pages does not support custom COOP/COEP headers; host '
                    'on Cloudflare Pages, Firebase Hosting, Netlify, or Vercel '
                    'to unlock multi-threaded Skwasm.'
              : 'Serve Cross-Origin-Opener-Policy: same-origin and '
                    'Cross-Origin-Embedder-Policy: credentialless (or '
                    'require-corp).',
        ),
      );
    }

    _addDuplicateNetworkFindings(coldBoot, findings);
    _addLargeColdAssetFinding(coldBoot, findings);
  }

  static void _addDuplicateNetworkFindings(
    ColdBootMetrics coldBoot,
    List<AuditFinding> findings,
  ) {
    final fontDuplicates = coldBoot.duplicateAssetUrls
        .where(_fontUrlPattern.hasMatch)
        .toList();
    final otherDuplicates = coldBoot.duplicateAssetUrls
        .where((String u) => !_fontUrlPattern.hasMatch(u))
        .toList();

    if (fontDuplicates.isNotEmpty) {
      findings.add(
        AuditFinding(
          id: 'PR-NET-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'fonts',
          title: 'Duplicate font fetches on cold boot',
          detail:
              '${fontDuplicates.length} font URL(s) fetched multiple times '
              'over the network: ${fontDuplicates.take(4).join(', ')}.',
          remediation:
              'Deduplicate FontManifest declarations and ensure preload/CORS '
              'credentials match Flutter font requests.',
        ),
      );
    }

    if (otherDuplicates.isNotEmpty) {
      findings.add(
        AuditFinding(
          id: 'PR-NET-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'network',
          title: 'Duplicate static asset fetches on cold boot',
          detail:
              '${otherDuplicates.length} asset URL(s) fetched multiple times '
              'over the network: ${otherDuplicates.take(4).join(', ')}.',
          remediation:
              'Eliminate redundant preloads or mismatched credential modes '
              'that bypass browser cache reuse.',
        ),
      );
    }
  }

  static void _addLargeColdAssetFinding(
    ColdBootMetrics coldBoot,
    List<AuditFinding> findings,
  ) {
    final offenders = coldBoot.topAssets.where(_isLargeNonCodeAsset).toList();
    if (offenders.isEmpty) return;

    var totalBytes = 0;
    for (final a in offenders) {
      totalBytes += a.wireBytes;
    }
    final summary = offenders.take(4).map(_formatColdAssetSample).join(', ');
    final extra = offenders.length > 4
        ? ', and ${offenders.length - 4} more'
        : '';
    final hasImages = offenders.any((TopColdAsset a) => a.category == 'image');
    final remediation = hasImages
        ? 'Strip EXIF/ICC metadata and recompress large images (WebP/AVIF or '
              'quality-80 JPEG), and defer off-screen or inactive-tab assets '
              'past initial boot.'
        : 'Subset large fonts (pyftsubset / Material tree-shaking) or defer '
              'heavy non-critical assets past initial boot.';
    findings.add(
      AuditFinding(
        id: 'PR-NET-03',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'network',
        title: 'Large non-code asset(s) fetched on cold boot',
        detail:
            '${offenders.length} non-code asset(s) transferred $totalBytes '
            'wire bytes during initial load: $summary$extra.',
        remediation: remediation,
        impactBytes: totalBytes,
      ),
    );
  }

  static bool _isLargeNonCodeAsset(TopColdAsset asset) {
    if (asset.category == 'engine' ||
        asset.category == 'app_code' ||
        asset.category == 'script') {
      return false;
    }
    if (asset.wireBytes >= _largeColdAssetMinBytes) return true;
    final pct = asset.percentOfColdBoot ?? 0.0;
    return asset.wireBytes >= _largeColdAssetPctMinBytes &&
        pct >= _largeColdAssetMinPercent;
  }

  static String _formatColdAssetSample(TopColdAsset asset) {
    final pct = asset.percentOfColdBoot != null
        ? ', ${asset.percentOfColdBoot}% of cold boot'
        : '';
    return '${asset.path} (${asset.wireBytes} B$pct)';
  }

  static void _addWarmReloadFindings(
    WarmReloadMetrics warm,
    List<AuditFinding> findings,
  ) {
    final highRevalRatio =
        warm.requestCount > 0 &&
        warm.revalidated304Count >= 3 &&
        (warm.revalidated304Count / warm.requestCount) >= 0.4;
    final excessiveRevalidations =
        warm.revalidated304Count >= 5 || highRevalRatio;
    if (excessiveRevalidations) {
      findings.add(
        AuditFinding(
          id: 'PR-CH-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'caching',
          title: 'Excessive HTTP 304 revalidations on warm reload',
          detail:
              'Warm reload triggered ${warm.revalidated304Count} HTTP 304 '
              'revalidation(s) across ${warm.requestCount} request(s) '
              '(${warm.fromDiskCacheCount} direct disk-cache hit(s)).',
          remediation:
              'Use content-hashed filenames with '
              'Cache-Control: public, max-age=31536000, immutable so warm '
              'loads skip round-trip 304 checks.',
        ),
      );
    }

    final uncachedWarm =
        warm.coldWireBytes > 64 * 1024 &&
        warm.warmWireBytes > (warm.coldWireBytes * 0.5);
    if (uncachedWarm) {
      findings.add(
        AuditFinding(
          id: 'PR-CH-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'caching',
          title: 'Warm reload re-downloaded core payloads over the network',
          detail:
              'Warm reload transferred ${warm.warmWireBytes} wire bytes vs. '
              '${warm.coldWireBytes} cold bytes (${warm.fromDiskCacheCount} '
              'disk-cache hit(s), ${warm.uncachedNetworkCount} uncached 200s).',
          remediation:
              'Remove no-store / short max-age from hashed Wasm, JS, and '
              'asset responses so the browser disk cache serves repeat visits.',
          impactBytes: warm.warmWireBytes,
        ),
      );
    }

    if (!excessiveRevalidations && !uncachedWarm && warm.coldWireBytes > 0) {
      final entrypointNote = warm.entrypointDiskCachedWithMaxAge
          ? ' Note: entrypoint(s) skipped 304 revalidation due to '
                '"${warm.entrypointCacheControl ?? 'positive max-age'}", '
                'which can serve stale builds within that TTL window.'
          : '';
      findings.add(
        AuditFinding(
          id: 'PR-CH-OK',
          severity: FindingSeverity.ok,
          owner: FindingOwner.app,
          category: 'caching',
          title: 'Warm reload served assets efficiently from disk cache',
          detail:
              'Wire bytes dropped from ${warm.coldWireBytes} to '
              '${warm.warmWireBytes} (${warm.fromDiskCacheCount} disk-cache '
              'hit(s), ${warm.revalidated304Count} 304 revalidation(s)).'
              '$entrypointNote',
        ),
      );
    }
  }

  static void _addA11yTreeFindings(
    A11yProbeSummary a11y,
    List<AuditFinding> findings,
  ) {
    if (a11y.stutteredLabels.isNotEmpty) {
      final sampleLabels = a11y.stutteredLabels
          .take(4)
          .map((String s) => '"$s"')
          .join(', ');
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Stuttered duplicate accessibility labels detected',
          detail:
              'Found ${a11y.stutteredLabels.length} duplicated label(s): '
              '$sampleLabels.',
          remediation:
              'Avoid duplicating identical Tooltip messages and Semantics '
              'labels on the same control (use excludeFromSemantics on one).',
        ),
      );
    }

    if (a11y.unlabeledInputCount > 0) {
      final sampleInputs = a11y.unlabeledInputs.take(4).join(', ');
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-03',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Unlabeled input/textarea control(s) (WCAG 4.1.2)',
          detail:
              'Found ${a11y.unlabeledInputCount} editable control(s) missing '
              'an accessible name ($sampleInputs).',
          remediation:
              'Provide InputDecoration.labelText or Semantics(label: ...) on '
              'every text field and interactive input.',
        ),
      );
    }

    final populatedTree =
        a11y.domSemanticsNodeCount >= 10 || a11y.axNonIgnoredNodeCount >= 10;
    if (populatedTree && a11y.missingStructuralRoles.contains('heading')) {
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-04',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Missing heading role in accessibility tree',
          detail:
              'Populated semantics tree (${a11y.domSemanticsNodeCount} DOM / '
              '${a11y.axNonIgnoredNodeCount} AX nodes) has no heading role.',
          remediation:
              'Mark the primary page or section title with '
              'Semantics(header: true) or headingLevel.',
        ),
      );
    }

    _addUnlabeledInteractiveFinding(a11y, findings);
    _addSmallHitTargetFinding(a11y, findings);

    if (a11y.hasRootWrappingMenubar) {
      findings.add(
        const AuditFinding(
          id: 'PR-A11Y-05',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Root-wrapping role="menubar" encloses page content',
          detail:
              'A top-level role="menubar" container wraps primary page '
              'content, causing screen readers to treat document controls as '
              'menu items.',
          remediation:
              'Scope MenuBar/PlatformMenuBar to the toolbar header instead of '
              'wrapping the full page body.',
        ),
      );
    }
  }

  static void _addUnlabeledInteractiveFinding(
    A11yProbeSummary a11y,
    List<AuditFinding> findings,
  ) {
    if (a11y.unlabeledInteractiveCount <= 0) return;
    final controls = a11y.unlabeledInteractiveControls;
    final sample = controls
        .take(4)
        .map((UnlabeledInteractiveControl c) => c.displayLabel)
        .join(', ');
    final extra = a11y.unlabeledInteractiveCount > 4
        ? ', and ${a11y.unlabeledInteractiveCount - 4} more'
        : '';
    final hasWrappedTooltip = controls.any(
      (UnlabeledInteractiveControl c) => c.ancestorLabel != null,
    );
    findings.add(
      AuditFinding(
        id: 'PR-A11Y-10',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'a11y',
        title: 'Unlabeled focusable interactive control(s) (WCAG 4.1.2)',
        detail:
            'Found ${a11y.unlabeledInteractiveCount} focusable interactive '
            'AXNode(s) with an empty accessible name: $sample$extra.',
        remediation: hasWrappedTooltip
            ? 'Pass tooltip: directly on IconButton (or use '
                  'Semantics(label: ..., button: true)) instead of wrapping an '
                  'unlabeled button inside an outer Tooltip widget.'
            : 'Provide an explicit accessible name via IconButton.tooltip, '
                  'Semantics(label: ...), or visible button text.',
      ),
    );
  }

  static void _addSmallHitTargetFinding(
    A11yProbeSummary a11y,
    List<AuditFinding> findings,
  ) {
    if (a11y.smallHitTargetCount <= 0) return;
    final targets = a11y.smallHitTargets;
    final sample = targets
        .take(4)
        .map((SmallHitTarget t) => t.displayLabel)
        .join(', ');
    final extra = a11y.smallHitTargetCount > 4
        ? ', and ${a11y.smallHitTargetCount - 4} more'
        : '';
    findings.add(
      AuditFinding(
        id: 'PR-A11Y-11',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'a11y',
        title: 'Focusable target(s) smaller than 24x24px (WCAG 2.5.8)',
        detail:
            'Found ${a11y.smallHitTargetCount} focusable control(s) below '
            '24x24px minimum target size: $sample$extra.',
        remediation:
            'Increase padding or minimumSize (MaterialTapTargetSize / '
            'ConstrainedBox) so interactive controls meet at least 24x24 CSS '
            'pixels.',
      ),
    );
  }

  static void _addImeAndKeyboardFindings(
    A11yProbeSummary a11y,
    List<AuditFinding> findings,
  ) {
    if (a11y.hasOffscreenImeTrap) {
      final sample = a11y.offscreenImeInputs.first;
      findings.add(
        AuditFinding(
          id: 'PR-IME-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'ime',
          title: 'Off-screen <flt-text-editing-host> IME trap detected',
          detail:
              '${a11y.offscreenImeInputs.length} editing input(s) inside '
              '<flt-text-editing-host> positioned off-screen (e.g. '
              '<${sample.tag}> at (${sample.x}, ${sample.y})).',
          remediation:
              'Ensure custom text editors report active editable geometry and '
              'transforms to TextInputConnection so IME candidate windows and '
              'magnifiers stay aligned with the caret.',
        ),
      );
    }

    if (a11y.keyboardTrapDetected) {
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-01',
          severity: FindingSeverity.fail,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Keyboard focus trap detected (WCAG 2.1.2)',
          detail:
              'Repeated Tab, Shift+Tab, and Escape key presses could not '
              'move focus away from ${a11y.keyboardTrapElement ?? 'element'}.',
          remediation:
              'Allow Tab/Shift+Tab traversal or an explicit Escape exit from '
              'custom focusable editors and modal widgets.',
        ),
      );
    }

    if (a11y.silentReparentBlurCount > 0) {
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-06',
          severity: FindingSeverity.warn,
          owner: FindingOwner.platform,
          category: 'a11y',
          title: 'Silent DOM reparenting focus loss (WCAG 2.4.3)',
          detail:
              'Detected ${a11y.silentReparentBlurCount} silent focus drop(s) '
              'during DOM node removal/reparenting without an explicit '
              'blur() call.',
          remediation:
              'Keep stable semantics boundaries around focused controls and '
              'upgrade to a Flutter Web engine build preserving DOM focus '
              'across role updates.',
          upstreamIssue: _reparentBlurUpstreamIssue,
        ),
      );
    }
  }

  static void _addA11yFocusFindings(
    A11yProbeSummary a11y, {
    required bool a11yFocusRequested,
    required List<AuditFinding> findings,
  }) {
    if (!a11yFocusRequested && a11y.focusContrastSamples.isEmpty) return;
    final measured = a11y.focusContrastSamples
        .where((FocusContrastSample s) => !s.skipped && s.contrastRatio != null)
        .toList();
    if (measured.isEmpty) {
      if (a11y.focusContrastSamples.isNotEmpty) {
        findings.add(
          AuditFinding(
            id: 'PR-A11Y-09',
            severity: FindingSeverity.info,
            owner: FindingOwner.app,
            category: 'a11y',
            title: 'Focus contrast sampling skipped for all sampled controls',
            detail:
                '${a11y.focusContrastSamples.length} focusable control(s) '
                'could not be measured (e.g. '
                '${a11y.focusContrastSamples.first.skipReason ?? 'skipped'}).',
          ),
        );
      }
      return;
    }

    final m3Capped = measured
        .where((FocusContrastSample s) => s.isM3TenPercentCeiling)
        .toList();
    final otherLow = measured
        .where(
          (FocusContrastSample s) =>
              !s.passesWcag1411 && !s.isM3TenPercentCeiling,
        )
        .toList();

    if (m3Capped.isNotEmpty) {
      final ratios =
          m3Capped.map((FocusContrastSample s) => s.contrastRatio!).toList()
            ..sort();
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-07',
          severity: FindingSeverity.warn,
          owner: FindingOwner.platform,
          category: 'a11y',
          title:
              'Material 3 default 0.10-alpha focus contrast ceiling '
              '(<= 1.35:1, WCAG 1.4.11)',
          detail:
              '${m3Capped.length} of ${measured.length} sampled control(s) '
              'measured ${ratios.first.toStringAsFixed(2)}:1-'
              '${ratios.last.toStringAsFixed(2)}:1 (< 3.0:1). Default M3 '
              '0.10-opacity focus overlays mathematically cap near 1.26:1.',
          remediation:
              'Add an explicit >= 3.0:1 focus outline via ButtonStyle.side or '
              'FocusableActionDetector while tracking upstream Flutter '
              'focus-ring defaults.',
          upstreamIssue: _m3FocusUpstreamIssue,
        ),
      );
    }

    if (otherLow.isNotEmpty) {
      final examples = otherLow
          .take(4)
          .map(
            (FocusContrastSample s) =>
                '${s.displayLabel} (${s.contrastRatio!.toStringAsFixed(2)}:1)',
          )
          .join(', ');
      final extra = otherLow.length > 4
          ? ', and ${otherLow.length - 4} more'
          : '';
      final hasImperceptible = otherLow.any(
        (FocusContrastSample s) => s.contrastRatio! < 1.06,
      );
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-08',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: hasImperceptible
              ? 'Missing or imperceptible keyboard focus indicator '
                    '(WCAG 2.4.7 / 1.4.11)'
              : 'Low keyboard focus indicator contrast (< 3.0:1, WCAG 1.4.11)',
          detail:
              '${otherLow.length} control(s) failed keyboard focus visibility '
              '/ contrast: $examples$extra.',
          remediation:
              'Render a high-contrast (>= 3.0:1) visual focus indicator for '
              'keyboard focus states.',
        ),
      );
    }

    if (m3Capped.isEmpty && otherLow.isEmpty) {
      findings.add(
        AuditFinding(
          id: 'PR-A11Y-FOCUS-OK',
          severity: FindingSeverity.ok,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Sampled controls pass WCAG 1.4.11 focus contrast',
          detail:
              'All ${measured.length} measured focusable control(s) achieved '
              '>= 3.0:1 focus indicator contrast.',
        ),
      );
    }
  }

  /// Returns `true` if [renderer] indicates a headless software WebGL engine.
  static bool isSoftwareWebglRenderer(String? renderer) =>
      renderer != null && _softwareRendererPattern.hasMatch(renderer);

  /// Finds focusable, non-disabled interactive Chrome AXNodes missing an
  /// accessible name, annotating tooltip-style wrapper ancestors when present.
  static List<UnlabeledInteractiveControl> findUnlabeledInteractiveControls(
    List<Map<String, Object?>> axNodes,
  ) => _extractUnlabeledInteractiveControls(axNodes);

  /// Ranks the largest non-cached cold-boot network transfers by wire bytes.
  static List<TopColdAsset> extractTopColdAssets(
    List<CdpNetworkRecord> requests,
    int totalWireBytes,
  ) => _extractTopColdAssets(requests, totalWireBytes);

  /// Returns `true` when [label] repeats the same phrase back-to-back
  /// (e.g. `"Bold (Ctrl+B) Bold (Ctrl+B)"`).
  static bool isStutteredLabel(String label) {
    final normalized = label.trim().replaceAll(RegExp(r'\s+'), ' ');
    if (normalized.length < 7) return false;
    final match = _stutteredLabelPattern.firstMatch(normalized);
    if (match != null && _hasAsciiLetterPattern.hasMatch(match.group(1)!)) {
      return true;
    }
    return _hasAdjacentDuplicateLines(label);
  }

  static bool _hasAdjacentDuplicateLines(String label) {
    if (!label.contains('\n')) return false;
    final lines = label
        .split('\n')
        .map((String s) => s.trim())
        .where((String s) => s.length >= 3)
        .toList();
    for (var i = 1; i < lines.length; i++) {
      final prev = lines[i - 1];
      if (prev.toLowerCase() == lines[i].toLowerCase() &&
          _hasAsciiLetterPattern.hasMatch(prev)) {
        return true;
      }
    }
    return false;
  }

  /// Filters [labels] to stuttered duplicates and collapses whitespace variants
  /// (such as DOM newline vs AXTree space-collapsed duplicates).
  static List<String> dedupeStutteredLabels(Iterable<String> labels) {
    final unique = <String>{};
    for (final raw in labels) {
      if (!isStutteredLabel(raw)) continue;
      final normalized = raw.trim().replaceAll(_whitespaceRunPattern, ' ');
      if (normalized.isNotEmpty) {
        unique.add(normalized);
      }
    }
    return unique.toList()..sort();
  }

  /// Detects a WCAG 2.1.2 keyboard focus trap from recorded [steps].
  ///
  /// Requires at least two focusable controls on the page so single-control
  /// views are never falsely flagged.
  static ({bool trapped, String? element}) detectKeyboardTrap(
    List<KeyboardStep> steps, {
    required int focusableCount,
  }) {
    if (focusableCount < 2 || steps.length < 4) {
      return (trapped: false, element: null);
    }
    final tabSteps = steps
        .where((KeyboardStep s) => s.key == 'Tab' && !s.isBody)
        .toList();
    if (tabSteps.length < 3) return (trapped: false, element: null);

    final stuckKey = tabSteps.last.targetKey;
    if (_countTrailingTargetRun(tabSteps, stuckKey) < 3) {
      return (trapped: false, element: null);
    }

    final escaped = steps.any(
      (KeyboardStep s) =>
          (s.key == 'Shift+Tab' || s.key == 'Escape') &&
          s.targetKey != stuckKey,
    );
    if (escaped) return (trapped: false, element: null);
    return (trapped: true, element: tabSteps.last.displayLabel);
  }

  static int _countTrailingTargetRun(List<KeyboardStep> steps, String key) {
    var count = 0;
    for (var i = steps.length - 1; i >= 0; i--) {
      if (steps[i].targetKey != key) break;
      count++;
    }
    return count;
  }

  /// Finds asset URLs fetched redundantly over the network during a load.
  static List<String> findDuplicateAssetUrls(List<CdpNetworkRecord> requests) {
    final counts = <String, int>{};
    for (final rec in requests) {
      if (!_isCountableNetworkAsset(rec)) continue;
      final normalized = _normalizeAssetUrl(rec.url);
      counts[normalized] = (counts[normalized] ?? 0) + 1;
    }
    final duplicates =
        counts.entries
            .where((MapEntry<String, int> e) => e.value >= 2)
            .map((MapEntry<String, int> e) => e.key)
            .toList()
          ..sort();
    return duplicates;
  }

  static bool _isCountableNetworkAsset(CdpNetworkRecord rec) {
    if (rec.method.toUpperCase() != 'GET') return false;
    if (rec.failure != null || rec.fromMemoryCache) return false;
    if (rec.status != 200 && rec.status != 304) return false;
    final lower = rec.url.toLowerCase();
    return lower.startsWith('http://') || lower.startsWith('https://');
  }

  static String _normalizeAssetUrl(String rawUrl) {
    final parsed = Uri.tryParse(rawUrl);
    if (parsed == null) return rawUrl;
    return parsed.removeFragment().toString();
  }

  /// Computes WCAG 2.1 contrast ratio between two sRGB colors (`1.0`..`21.0`).
  static double wcagContrastRatio(
    int r1,
    int g1,
    int b1,
    int r2,
    int g2,
    int b2,
  ) {
    final l1 = _relativeLuminance(r1, g1, b1);
    final l2 = _relativeLuminance(r2, g2, b2);
    final lighter = math.max(l1, l2);
    final darker = math.min(l1, l2);
    return (lighter + 0.05) / (darker + 0.05);
  }

  static double _relativeLuminance(int r, int g, int b) =>
      0.2126 * _linearizeChannel(r) +
      0.7152 * _linearizeChannel(g) +
      0.0722 * _linearizeChannel(b);

  static double _linearizeChannel(int channel) {
    final s = channel / 255.0;
    return s <= 0.04045
        ? s / 12.92
        : math.pow((s + 0.055) / 1.055, 2.4).toDouble();
  }

  /// Decodes two same-sized 8-bit non-interlaced PNG clips in pure Dart and
  /// computes the 95th-percentile WCAG 1.4.11 contrast ratio of changed pixels.
  static ({double contrastRatio, int changedPixels})? computePngFocusContrast(
    Uint8List beforePng,
    Uint8List afterPng,
  ) {
    final before = _decodePng(beforePng);
    final after = _decodePng(afterPng);
    if (before == null || after == null) return null;
    if (before.width != after.width || before.height != after.height) {
      return null;
    }

    final ratios = <double>[];
    final pixelCount = before.width * before.height;
    for (var i = 0; i < pixelCount; i++) {
      final (r1, g1, b1) = before.rgbAt(i);
      final (r2, g2, b2) = after.rgbAt(i);
      final delta = (r1 - r2).abs() + (g1 - g2).abs() + (b1 - b2).abs();
      if (delta >= 6) {
        ratios.add(wcagContrastRatio(r1, g1, b1, r2, g2, b2));
      }
    }
    if (ratios.isEmpty) {
      return (contrastRatio: 1.0, changedPixels: 0);
    }
    ratios.sort();
    final idx = ((ratios.length - 1) * 0.95).floor();
    return (contrastRatio: ratios[idx], changedPixels: ratios.length);
  }
}

class _ColdPassResult {
  const _ColdPassResult({
    required this.finalUrl,
    this.landingServerHeader,
    required this.flutterReady,
    required this.detectedIframeUrl,
    required this.detectedIframeUrls,
    required this.runtime,
    required this.coldBoot,
    required this.a11y,
  }) : followIframeUri = null;

  const _ColdPassResult.redirect({
    required this.followIframeUri,
    required this.detectedIframeUrls,
  }) : finalUrl = '',
       landingServerHeader = null,
       flutterReady = false,
       detectedIframeUrl = null,
       runtime = const RuntimeFingerprint(
         hasFlutterView: false,
         hasCanvas: false,
         hasFlutterGlobal: false,
         hasFlutterConfiguration: false,
         renderer: 'unknown',
         compileTarget: 'unknown',
         hasCanvasKit: false,
         crossOriginIsolated: false,
         isSoftwareRenderer: false,
       ),
       coldBoot = const ColdBootMetrics(wireBytes: 0, requestCount: 0),
       a11y = const A11yProbeSummary();

  final Uri? followIframeUri;
  final String finalUrl;
  final String? landingServerHeader;
  final bool flutterReady;
  final String? detectedIframeUrl;
  final List<String> detectedIframeUrls;
  final RuntimeFingerprint runtime;
  final ColdBootMetrics coldBoot;
  final A11yProbeSummary a11y;
}

class _ReadinessSettleTracker {
  DateTime? _nonFlutterCompleteAt;
  DateTime? _htmlRendererCompleteAt;

  _ReadinessSnapshot? checkSettled(_ReadinessSnapshot snap) {
    if (snap.hasFlutterView &&
        !snap.hasCanvas &&
        snap.readyState == 'complete') {
      _htmlRendererCompleteAt ??= DateTime.now();
      if (_elapsedMs(_htmlRendererCompleteAt!) >= 4000) {
        return snap.withReady(true);
      }
    }
    if (snap.readyState == 'complete' && !snap.hasFlutterScripts) {
      _nonFlutterCompleteAt ??= DateTime.now();
      final settleMs = snap.iframes.isNotEmpty ? 900 : 2500;
      if (_elapsedMs(_nonFlutterCompleteAt!) >= settleMs) {
        return snap;
      }
    }
    return null;
  }

  static int _elapsedMs(DateTime since) =>
      DateTime.now().difference(since).inMilliseconds;
}

class _ReadinessSnapshot {
  const _ReadinessSnapshot({
    required this.ready,
    required this.hasFlutterView,
    required this.hasCanvas,
    required this.hasFlutterScripts,
    required this.readyState,
    required this.href,
    required this.firstPostBootRafMs,
    required this.iframes,
  });

  const _ReadinessSnapshot.empty()
    : ready = false,
      hasFlutterView = false,
      hasCanvas = false,
      hasFlutterScripts = false,
      readyState = 'loading',
      href = null,
      firstPostBootRafMs = null,
      iframes = const <Map<Object?, Object?>>[];

  factory _ReadinessSnapshot.fromMap(Map<Object?, Object?> map) {
    final rawFrames = map['iframes'];
    final frames = rawFrames is List<Object?>
        ? rawFrames.whereType<Map<Object?, Object?>>().toList()
        : const <Map<Object?, Object?>>[];
    return _ReadinessSnapshot(
      ready: map['ready'] == true,
      hasFlutterView: map['hasFlutterView'] == true,
      hasCanvas: map['hasCanvas'] == true,
      hasFlutterScripts: map['hasFlutterScripts'] == true,
      readyState: _asNonEmptyString(map['readyState']) ?? 'loading',
      href: _asNonEmptyString(map['href']),
      firstPostBootRafMs: _asIntOrNull(map['firstPostBootRafMs']),
      iframes: frames,
    );
  }

  _ReadinessSnapshot withReady(bool value) => _ReadinessSnapshot(
    ready: value,
    hasFlutterView: hasFlutterView,
    hasCanvas: hasCanvas,
    hasFlutterScripts: hasFlutterScripts,
    readyState: readyState,
    href: href,
    firstPostBootRafMs: firstPostBootRafMs,
    iframes: iframes,
  );

  final bool ready;
  final bool hasFlutterView;
  final bool hasCanvas;
  final bool hasFlutterScripts;
  final String readyState;
  final String? href;
  final int? firstPostBootRafMs;
  final List<Map<Object?, Object?>> iframes;
}

Uri _resolveNavigatedUri(String? href, Uri fallback) {
  if (href == null || href.isEmpty || href == 'about:blank') {
    return fallback;
  }
  final parsed = Uri.tryParse(href);
  if (parsed == null || !parsed.hasScheme) return fallback;
  return parsed;
}

ColdBootMetrics _buildColdBootMetrics({
  required ChromeCdpSession session,
  required Map<Object?, Object?> rawFp,
  required Map<String, num> perfMetrics,
  required int? skwasmLinearHeapBytes,
}) {
  final longTasks = _extractIntList(rawFp['longTasks']);
  var totalLongMs = 0;
  var maxLongMs = 0;
  for (final ms in longTasks) {
    totalLongMs += ms;
    if (ms > maxLongMs) maxLongMs = ms;
  }

  final failedCount = session.requests
      .where((CdpNetworkRecord r) => r.failure != null)
      .length;
  final jsHeap = perfMetrics['JSHeapUsedSize']?.round();
  final totalWire = _sumNetworkWireBytes(session.requests);

  return ColdBootMetrics(
    wireBytes: totalWire,
    requestCount: session.requests.length,
    failedRequestCount: failedCount,
    duplicateAssetUrls: CdpProbe.findDuplicateAssetUrls(session.requests),
    topAssets: _extractTopColdAssets(session.requests, totalWire),
    flutterViewMountMs: _asIntOrNull(rawFp['flutterViewMountMs']),
    canvasMountMs: _asIntOrNull(rawFp['canvasMountMs']),
    firstPostBootRafMs: _asIntOrNull(rawFp['firstPostBootRafMs']),
    jsHeapUsedBytes: jsHeap,
    skwasmLinearHeapBytes: skwasmLinearHeapBytes,
    longTaskCount: longTasks.length,
    totalLongTaskMs: totalLongMs,
    maxLongTaskMs: maxLongMs,
    consoleErrorCount: session.consoleErrors.length,
    consoleErrors: List<String>.unmodifiable(session.consoleErrors),
  );
}

List<TopColdAsset> _extractTopColdAssets(
  List<CdpNetworkRecord> requests,
  int totalWireBytes,
) {
  final ranked =
      requests
          .where(
            (CdpNetworkRecord r) => !r.isFromCache && r.encodedDataLength > 0,
          )
          .toList()
        ..sort(
          (CdpNetworkRecord a, CdpNetworkRecord b) =>
              b.encodedDataLength.compareTo(a.encodedDataLength),
        );
  return ranked.take(8).map((CdpNetworkRecord r) {
    final pct = totalWireBytes > 0
        ? ((r.encodedDataLength / totalWireBytes) * 1000).round() / 10.0
        : null;
    return TopColdAsset(
      url: r.url,
      path: r.path,
      wireBytes: r.encodedDataLength,
      category: _classifyColdAssetCategory(r),
      mimeType: r.mimeType,
      percentOfColdBoot: pct,
    );
  }).toList();
}

String _classifyColdAssetCategory(CdpNetworkRecord r) {
  final path = r.path.toLowerCase();
  final fileName = path.split('/').last;
  final mime = (r.mimeType ?? '').toLowerCase();
  if (_isEngineRuntimeAsset(path, fileName)) return 'engine';
  if (_isAppCodeAsset(fileName, mime)) return 'app_code';
  if (mime.startsWith('image/') || _imageUrlPattern.hasMatch(r.url)) {
    return 'image';
  }
  if (mime.contains('font') || _fontUrlPattern.hasMatch(r.url)) return 'font';
  if (mime.contains('javascript') || _scriptUrlPattern.hasMatch(r.url)) {
    return 'script';
  }
  return 'other';
}

bool _isEngineRuntimeAsset(String lowerPath, String fileName) {
  const engineFiles = <String>{
    'skwasm.wasm',
    'skwasm.js',
    'skwasm_heavy.wasm',
    'skwasm_heavy.js',
    'canvaskit.wasm',
    'canvaskit.js',
  };
  if (engineFiles.contains(fileName)) return true;
  return lowerPath.contains('/canvaskit/') ||
      lowerPath.contains('/flutter-canvaskit/');
}

bool _isAppCodeAsset(String fileName, String lowerMime) =>
    fileName.startsWith('main.dart') ||
    fileName == 'flutter_bootstrap.js' ||
    fileName == 'flutter.js' ||
    fileName.endsWith('.wasm') ||
    lowerMime == 'application/wasm';

String? _extractLandingServerHeader(
  List<CdpNetworkRecord> requests,
  Uri effectiveUri,
) {
  for (final r in requests) {
    if (r.serverHeader == null) continue;
    final recUri = Uri.tryParse(r.url);
    if (recUri != null &&
        recUri.host.toLowerCase() == effectiveUri.host.toLowerCase()) {
      return r.serverHeader;
    }
  }
  return null;
}

WarmReloadMetrics _buildWarmReloadMetrics({
  required int coldWireBytes,
  required List<CdpNetworkRecord> requests,
  required Map<Object?, Object?> rawFp,
  Uri? targetUri,
}) {
  var fromDisk = 0;
  var fromMemory = 0;
  var fromSw = 0;
  var reval304 = 0;
  var uncached = 0;

  for (final r in requests) {
    if (r.fromServiceWorker) {
      fromSw++;
    } else if (r.fromMemoryCache) {
      fromMemory++;
    } else if (r.fromDiskCache) {
      fromDisk++;
    } else if (r.status == 304) {
      reval304++;
    } else if (r.status == 200) {
      uncached++;
    }
  }

  final entrypointCache = _detectEntrypointDiskCacheMaxAge(requests, targetUri);

  return WarmReloadMetrics(
    coldWireBytes: coldWireBytes,
    warmWireBytes: _sumNetworkWireBytes(requests),
    requestCount: requests.length,
    fromDiskCacheCount: fromDisk,
    fromMemoryCacheCount: fromMemory,
    fromServiceWorkerCount: fromSw,
    revalidated304Count: reval304,
    uncachedNetworkCount: uncached,
    entrypointDiskCachedWithMaxAge: entrypointCache.cachedWithMaxAge,
    entrypointCacheControl: entrypointCache.cacheControl,
    flutterViewMountMs: _asIntOrNull(rawFp['flutterViewMountMs']),
    canvasMountMs: _asIntOrNull(rawFp['canvasMountMs']),
    firstPostBootRafMs: _asIntOrNull(rawFp['firstPostBootRafMs']),
  );
}

({bool cachedWithMaxAge, String? cacheControl})
_detectEntrypointDiskCacheMaxAge(
  List<CdpNetworkRecord> requests,
  Uri? targetUri,
) {
  for (final r in requests) {
    if (!r.fromDiskCache || r.cacheControl == null) continue;
    if (!_isEntrypointRequest(r, targetUri)) continue;
    final directives = CacheDirectives.parse(r.cacheControl);
    if (!directives.noCache && (directives.maxAge ?? 0) > 0) {
      return (cachedWithMaxAge: true, cacheControl: r.cacheControl);
    }
  }
  return (cachedWithMaxAge: false, cacheControl: null);
}

bool _isEntrypointRequest(CdpNetworkRecord r, Uri? targetUri) {
  if (targetUri != null) {
    final recHost = Uri.tryParse(r.url)?.host.toLowerCase();
    if (recHost != targetUri.host.toLowerCase()) return false;
  }
  final lowerPath = r.path.toLowerCase();
  if (lowerPath.endsWith('/flutter_bootstrap.js') ||
      lowerPath.endsWith('/index.html') ||
      lowerPath.endsWith('/')) {
    return true;
  }
  return targetUri != null && r.path == targetUri.path;
}

int _sumNetworkWireBytes(List<CdpNetworkRecord> requests) {
  var total = 0;
  for (final r in requests) {
    if (!r.isFromCache && r.encodedDataLength > 0) {
      total += r.encodedDataLength;
    }
  }
  return total;
}

A11yProbeSummary _assembleA11ySummary({
  required ({bool placeholderFound, bool activated}) activation,
  required List<Map<String, Object?>> axNodes,
  required Map<Object?, Object?> dom,
  required List<KeyboardStep> keyboardSteps,
  required ({bool trapped, String? element}) trap,
  required List<String> silentBlurs,
  required List<FocusContrastSample> focusSamples,
}) {
  final axInfo = _extractAxTreeInfo(axNodes);
  final roles = <String>{
    ...axInfo.roles,
    ..._extractStringList(dom['domRoles']),
  };
  final presentStructural = _structuralRoles.where(roles.contains).toList();
  final missingStructural = _structuralRoles
      .where((String r) => !roles.contains(r))
      .toList();

  final allLabels = <String>{
    ...axInfo.names,
    ..._extractStringList(dom['candidateLabels']),
  };
  final stuttered = CdpProbe.dedupeStutteredLabels(allLabels);

  final unlabeled = _extractUnlabeledInputs(dom['unlabeledInputs']);
  final unlabeledInteractive = _extractUnlabeledInteractiveControls(axNodes);
  final smallTargets = _extractSmallHitTargets(dom['smallTargets']);
  final offscreenIme = _extractOffscreenImeInputs(dom['textEditingInputs']);

  return A11yProbeSummary(
    semanticsPlaceholderFound: activation.placeholderFound,
    semanticsActivated: activation.activated,
    semanticsHostFound: dom['semanticsHostFound'] == true,
    domSemanticsNodeCount: _asIntOrNull(dom['domSemanticsNodeCount']) ?? 0,
    axTreeNodeCount: axNodes.length,
    axNonIgnoredNodeCount: axInfo.nonIgnoredCount,
    presentStructuralRoles: presentStructural,
    missingStructuralRoles: missingStructural,
    stutteredLabels: stuttered,
    unlabeledInputCount: unlabeled.length,
    unlabeledInputs: unlabeled,
    unlabeledInteractiveCount: unlabeledInteractive.length,
    unlabeledInteractiveControls: unlabeledInteractive,
    smallHitTargetCount: smallTargets.length,
    smallHitTargets: smallTargets,
    hasRootWrappingMenubar: dom['hasRootWrappingMenubar'] == true,
    offscreenImeInputs: offscreenIme,
    focusableCount: _asIntOrNull(dom['focusableCount']) ?? 0,
    keyboardSteps: keyboardSteps,
    keyboardTrapDetected: trap.trapped,
    keyboardTrapElement: trap.element,
    silentReparentBlurCount: silentBlurs.length,
    silentReparentBlurs: silentBlurs,
    focusContrastSamples: focusSamples,
  );
}

List<UnlabeledInteractiveControl> _extractUnlabeledInteractiveControls(
  List<Map<String, Object?>> axNodes,
) {
  final indexed = _indexAxNodes(axNodes);
  final out = <UnlabeledInteractiveControl>[];
  for (final node in axNodes) {
    final role = _unlabeledFocusableInteractiveRole(node);
    if (role == null) continue;
    final nodeId = _asNonEmptyString(node['nodeId']) ?? '';
    final ancestorLabel = _findWrapperAncestorLabel(
      nodeId,
      indexed.byId,
      indexed.parentById,
    );
    out.add(
      UnlabeledInteractiveControl(
        role: role,
        nodeId: nodeId,
        ancestorLabel: ancestorLabel,
      ),
    );
  }
  return out;
}

({Map<String, Map<String, Object?>> byId, Map<String, String> parentById})
_indexAxNodes(List<Map<String, Object?>> axNodes) {
  final byId = <String, Map<String, Object?>>{};
  final parentById = <String, String>{};
  for (final node in axNodes) {
    final id = _asNonEmptyString(node['nodeId']);
    if (id == null) continue;
    byId[id] = node;
    final parentId = _asNonEmptyString(node['parentId']);
    if (parentId != null) parentById[id] = parentId;
    final children = node['childIds'];
    if (children is List<Object?>) {
      for (final child in children) {
        final childId = _asNonEmptyString(child);
        if (childId != null) parentById.putIfAbsent(childId, () => id);
      }
    }
  }
  return (byId: byId, parentById: parentById);
}

String? _unlabeledFocusableInteractiveRole(Map<String, Object?> node) {
  if (node['ignored'] == true) return null;
  final role = _extractAxValue(node['role'])?.toLowerCase();
  if (role == null || !_interactiveAxRoles.contains(role)) return null;
  if (!_isAxPropertyTrue(node, 'focusable')) return null;
  if (_isAxPropertyTrue(node, 'disabled') ||
      _isAxPropertyTrue(node, 'hidden')) {
    return null;
  }
  final name = _extractAxValue(node['name']);
  return name == null ? role : null;
}

bool _isAxPropertyTrue(Map<String, Object?> node, String propertyName) {
  final props = node['properties'];
  if (props is! List<Object?>) return false;
  for (final item in props.whereType<Map<Object?, Object?>>()) {
    if (item['name'] != propertyName) continue;
    final valueMap = item['value'];
    if (valueMap is Map<Object?, Object?>) {
      return valueMap['value'] == true;
    }
  }
  return false;
}

String? _findWrapperAncestorLabel(
  String nodeId,
  Map<String, Map<String, Object?>> byId,
  Map<String, String> parentById,
) {
  var currentId = nodeId;
  for (var depth = 0; depth < 2; depth++) {
    final parentId = parentById[currentId];
    if (parentId == null) return null;
    final parent = byId[parentId];
    if (parent == null) return null;
    final role = _extractAxValue(parent['role'])?.toLowerCase() ?? '';
    if (!_wrapperAxRoles.contains(role)) return null;
    final label = _extractAxValue(parent['name']);
    if (label != null) return label;
    currentId = parentId;
  }
  return null;
}

List<SmallHitTarget> _extractSmallHitTargets(Object? raw) {
  if (raw is! List<Object?>) return const <SmallHitTarget>[];
  final out = <SmallHitTarget>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final w = _asIntOrNull(item['width']) ?? 0;
    final h = _asIntOrNull(item['height']) ?? 0;
    if (w < 4 || h < 4 || (w >= 24 && h >= 24)) continue;
    out.add(
      SmallHitTarget(
        tag: _asNonEmptyString(item['tag']) ?? 'element',
        id: _asNonEmptyString(item['id']) ?? '',
        role: _asNonEmptyString(item['role']) ?? '',
        ariaLabel: _asNonEmptyString(item['ariaLabel']) ?? '',
        width: w,
        height: h,
      ),
    );
  }
  return out;
}

({int nonIgnoredCount, Set<String> roles, Set<String> names})
_extractAxTreeInfo(List<Map<String, Object?>> axNodes) {
  var nonIgnored = 0;
  final roles = <String>{};
  final names = <String>{};
  for (final node in axNodes) {
    if (node['ignored'] == true) continue;
    nonIgnored++;
    final role = _extractAxValue(node['role'])?.toLowerCase();
    if (role != null && role.isNotEmpty) roles.add(role);
    final name = _extractAxValue(node['name']);
    if (name != null && name.length >= 3) names.add(name);
  }
  return (nonIgnoredCount: nonIgnored, roles: roles, names: names);
}

String? _extractAxValue(Object? raw) {
  if (raw is! Map<Object?, Object?>) return null;
  return _asNonEmptyString(raw['value']);
}

List<String> _extractCandidateIframes(
  List<Map<Object?, Object?>> rawFrames,
  Uri baseUri,
) {
  final ranked = <({String url, int area, bool inert})>[];
  final seen = <String>{};
  for (final frame in rawFrames) {
    final src = _asNonEmptyString(frame['src']);
    if (src == null || _isIgnoredIframeSrc(src)) continue;
    final resolved = baseUri.resolve(src).toString();
    if (!seen.add(resolved)) continue;
    final w = _asIntOrNull(frame['width']) ?? 0;
    final h = _asIntOrNull(frame['height']) ?? 0;
    ranked.add((url: resolved, area: w * h, inert: frame['inert'] == true));
  }
  ranked.sort((a, b) {
    if (a.inert != b.inert) return a.inert ? 1 : -1;
    return b.area.compareTo(a.area);
  });
  return ranked.map((e) => e.url).toList();
}

bool _isIgnoredIframeSrc(String src) {
  final lower = src.toLowerCase();
  if (lower.startsWith('about:') || lower.startsWith('javascript:')) {
    return true;
  }
  return _ignoredIframeHints.any(lower.contains);
}

Uri? _pickFollowableIframe({
  required bool allowFollowIframe,
  required bool allowCrossOriginIframe,
  required bool hasFlutterView,
  required bool flutterReady,
  required Uri targetUrl,
  required String? detectedIframeUrl,
}) {
  if (!allowFollowIframe || hasFlutterView || flutterReady) return null;
  if (detectedIframeUrl == null) return null;
  final iframeUri = Uri.tryParse(detectedIframeUrl);
  if (iframeUri == null || !iframeUri.hasScheme || iframeUri.host.isEmpty) {
    return null;
  }
  if (iframeUri.toString() == targetUrl.toString()) return null;
  if (!allowCrossOriginIframe && !_isSameOrigin(targetUrl, iframeUri)) {
    return null;
  }
  return iframeUri;
}

bool _isSameOrigin(Uri a, Uri b) =>
    a.scheme.toLowerCase() == b.scheme.toLowerCase() &&
    a.host.toLowerCase() == b.host.toLowerCase() &&
    _effectivePort(a) == _effectivePort(b);

int _effectivePort(Uri uri) {
  if (uri.hasPort) return uri.port;
  return uri.scheme.toLowerCase() == 'https' ? 443 : 80;
}

bool _isLoopbackHost(Uri uri) {
  final host = uri.host.toLowerCase();
  if (host == 'localhost' || host == '::1') return true;
  final addr = InternetAddress.tryParse(host);
  return addr != null && addr.isLoopback;
}

Map<String, Object?>? _buildClampedClip(Map<Object?, Object?> prep) {
  const pad = 4.0;
  final vw = _asDouble(prep['viewportWidth']);
  final vh = _asDouble(prep['viewportHeight']);
  final sx = _asDouble(prep['scrollX']);
  final sy = _asDouble(prep['scrollY']);
  final rawX = _asDouble(prep['x']);
  final rawY = _asDouble(prep['y']);
  final rawW = _asDouble(prep['width']);
  final rawH = _asDouble(prep['height']);
  if (rawW < 4 || rawH < 4 || vw <= 0 || vh <= 0) return null;

  final x = math.max(0.0, rawX - pad);
  final y = math.max(0.0, rawY - pad);
  final right = math.min(vw, rawX + rawW + pad);
  final bottom = math.min(vh, rawY + rawH + pad);
  final width = right - x;
  final height = bottom - y;
  if (width < 4 || height < 4) return null;
  return <String, Object?>{
    'x': x + sx,
    'y': y + sy,
    'width': width,
    'height': height,
    'scale': 1,
  };
}

KeyboardStep _keyboardStepFromMap(String key, Map<Object?, Object?> map) =>
    KeyboardStep(
      key: key,
      tag: _asNonEmptyString(map['tag']) ?? 'none',
      id: _asNonEmptyString(map['id']) ?? '',
      role: _asNonEmptyString(map['role']) ?? '',
      ariaLabel: _asNonEmptyString(map['ariaLabel']) ?? '',
      isBody: map['isBody'] == true,
      x: _asIntOrNull(map['x']) ?? 0,
      y: _asIntOrNull(map['y']) ?? 0,
      silentReparentBlurCount:
          _asIntOrNull(map['silentReparentBlurCount']) ?? 0,
    );

List<String> _extractUnlabeledInputs(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  final out = <String>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final tag = _asNonEmptyString(item['tag']) ?? 'input';
    final id = _asNonEmptyString(item['id']);
    final type = _asNonEmptyString(item['type']);
    final role = _asNonEmptyString(item['role']);
    final buf = StringBuffer(tag);
    if (id != null) buf.write('#$id');
    if (type != null) buf.write('[type=$type]');
    if (role != null) buf.write('[role=$role]');
    out.add(buf.toString());
  }
  return out;
}

List<OffscreenImeInput> _extractOffscreenImeInputs(Object? raw) {
  if (raw is! List<Object?>) return const <OffscreenImeInput>[];
  final out = <OffscreenImeInput>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final entry = OffscreenImeInput(
      tag: _asNonEmptyString(item['tag']) ?? 'input',
      x: _asIntOrNull(item['x']) ?? 0,
      y: _asIntOrNull(item['y']) ?? 0,
      width: _asIntOrNull(item['width']) ?? 0,
      height: _asIntOrNull(item['height']) ?? 0,
      isActive: item['isActive'] == true,
      ariaHidden: item['ariaHidden'] == true,
    );
    if (entry.isOffscreen) out.add(entry);
  }
  return out;
}

List<String> _extractSilentBlurs(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  final out = <String>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final target = _asNonEmptyString(item['target']) ?? 'unknown';
    final reason = _asNonEmptyString(item['reason']) ?? 'silent_blur';
    out.add('$target ($reason)');
  }
  return out;
}

Future<Map<Object?, Object?>> _evalMap(
  ChromeCdpSession session,
  String script,
) async {
  final value = await _safeEval(session, script);
  if (value is Map<Object?, Object?>) return value;
  return const <Object?, Object?>{};
}

Future<Object?> _safeEval(ChromeCdpSession session, String script) async {
  try {
    return await session.evaluate(script);
  } catch (_) {
    return null;
  }
}

Future<Map<String, num>> _safePerformanceMetrics(
  ChromeCdpSession session,
) async {
  try {
    return await session.getPerformanceMetrics();
  } on Exception {
    return const <String, num>{};
  }
}

Future<List<Map<String, Object?>>> _safeFullAxTree(
  ChromeCdpSession session,
) async {
  try {
    return await session.getFullAXTree();
  } on Exception {
    return const <Map<String, Object?>>[];
  }
}

void _safeDeleteDirectory(Directory? dir) {
  if (dir == null) return;
  try {
    if (dir.existsSync()) dir.deleteSync(recursive: true);
  } on FileSystemException {
    // Best-effort cleanup for temporary warm-reload profile directory.
  }
}

String? _asNonEmptyString(Object? value) {
  if (value is! String) return null;
  final trimmed = value.trim();
  return trimmed.isEmpty ? null : trimmed;
}

bool? _asBoolOrNull(Object? value) => value is bool ? value : null;

int? _asIntOrNull(Object? value) => value is num ? value.round() : null;

double _asDouble(Object? value) => value is num ? value.toDouble() : 0.0;

List<String> _extractStringList(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  return raw.whereType<String>().toList();
}

List<int> _extractIntList(Object? raw) {
  if (raw is! List<Object?>) return const <int>[];
  return raw.whereType<num>().map((num n) => n.round()).toList();
}

// ---------------------------------------------------------------------------
// Minimal pure-Dart 8-bit PNG decoder (for CSP-independent WCAG 1.4.11 diff)
// ---------------------------------------------------------------------------

const List<int> _pngSignature = <int>[137, 80, 78, 71, 13, 10, 26, 10];

class _DecodedPng {
  const _DecodedPng({
    required this.width,
    required this.height,
    required this.bpp,
    required this.pixels,
  });

  final int width;
  final int height;
  final int bpp;
  final Uint8List pixels;

  (int, int, int) rgbAt(int pixelIndex) {
    final offset = pixelIndex * bpp;
    if (bpp == 1 || bpp == 2) {
      final gray = pixels[offset];
      return (gray, gray, gray);
    }
    return (pixels[offset], pixels[offset + 1], pixels[offset + 2]);
  }
}

class _PngHeader {
  const _PngHeader({
    required this.width,
    required this.height,
    required this.bpp,
  });

  final int width;
  final int height;
  final int bpp;
}

_DecodedPng? _decodePng(Uint8List bytes) {
  if (!_hasPngSignature(bytes)) return null;
  final parsed = _extractPngChunks(bytes);
  if (parsed == null) return null;
  final raw = _safeZlibDecode(parsed.idat);
  if (raw == null) return null;
  final pixels = _unfilterPngScanlines(
    raw,
    width: parsed.header.width,
    height: parsed.header.height,
    bpp: parsed.header.bpp,
  );
  if (pixels == null) return null;
  return _DecodedPng(
    width: parsed.header.width,
    height: parsed.header.height,
    bpp: parsed.header.bpp,
    pixels: pixels,
  );
}

({_PngHeader header, Uint8List idat})? _extractPngChunks(Uint8List bytes) {
  final data = ByteData.sublistView(bytes);
  final idat = BytesBuilder(copy: false);
  _PngHeader? header;

  var offset = 8;
  while (offset + 12 <= bytes.length) {
    final length = data.getUint32(offset);
    final dataStart = offset + 8;
    final dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) return null;

    final type = String.fromCharCodes(bytes.sublist(offset + 4, dataStart));
    if (type == 'IHDR') {
      header = _parsePngIhdr(bytes, dataStart, length);
      if (header == null) return null;
    } else if (type == 'IDAT') {
      idat.add(bytes.sublist(dataStart, dataEnd));
    } else if (type == 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }
  if (header == null) return null;
  return (header: header, idat: idat.takeBytes());
}

bool _hasPngSignature(Uint8List bytes) {
  if (bytes.length < 33) return false;
  for (var i = 0; i < _pngSignature.length; i++) {
    if (bytes[i] != _pngSignature[i]) return false;
  }
  return true;
}

_PngHeader? _parsePngIhdr(Uint8List bytes, int start, int length) {
  if (length < 13) return null;
  final data = ByteData.sublistView(bytes, start, start + 13);
  final width = data.getUint32(0);
  final height = data.getUint32(4);
  final bitDepth = bytes[start + 8];
  final colorType = bytes[start + 9];
  final interlace = bytes[start + 12];
  if (width == 0 || height == 0 || bitDepth != 8 || interlace != 0) {
    return null;
  }
  final bpp = switch (colorType) {
    0 => 1,
    2 => 3,
    4 => 2,
    6 => 4,
    _ => 0,
  };
  if (bpp == 0) return null;
  return _PngHeader(width: width, height: height, bpp: bpp);
}

List<int>? _safeZlibDecode(Uint8List compressed) {
  if (compressed.isEmpty) return null;
  try {
    return zlib.decode(compressed);
  } on Exception {
    return null;
  }
}

Uint8List? _unfilterPngScanlines(
  List<int> raw, {
  required int width,
  required int height,
  required int bpp,
}) {
  final stride = width * bpp;
  if (raw.length < height * (stride + 1)) return null;
  final pixels = Uint8List(height * stride);
  for (var y = 0; y < height; y++) {
    final srcRow = y * (stride + 1);
    final filter = raw[srcRow];
    if (filter > 4) return null;
    _unfilterPngRow(
      raw: raw,
      pixels: pixels,
      srcStart: srcRow + 1,
      dstStart: y * stride,
      stride: stride,
      bpp: bpp,
      filter: filter,
      hasPrevRow: y > 0,
    );
  }
  return pixels;
}

void _unfilterPngRow({
  required List<int> raw,
  required Uint8List pixels,
  required int srcStart,
  required int dstStart,
  required int stride,
  required int bpp,
  required int filter,
  required bool hasPrevRow,
}) {
  for (var x = 0; x < stride; x++) {
    final hasLeft = x >= bpp;
    final left = hasLeft ? pixels[dstStart + x - bpp] : 0;
    final up = hasPrevRow ? pixels[dstStart - stride + x] : 0;
    final upLeft = hasLeft && hasPrevRow
        ? pixels[dstStart - stride + x - bpp]
        : 0;
    pixels[dstStart + x] = _unfilterPngByte(
      filter,
      raw[srcStart + x],
      left,
      up,
      upLeft,
    );
  }
}

int _unfilterPngByte(int filter, int rawByte, int left, int up, int upLeft) =>
    switch (filter) {
      0 => rawByte,
      1 => (rawByte + left) & 0xFF,
      2 => (rawByte + up) & 0xFF,
      3 => (rawByte + ((left + up) >> 1)) & 0xFF,
      4 => (rawByte + _paethPredictor(left, up, upLeft)) & 0xFF,
      _ => rawByte,
    };

int _paethPredictor(int a, int b, int c) {
  final p = a + b - c;
  final pa = (p - a).abs();
  final pb = (p - b).abs();
  final pc = (p - c).abs();
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}
