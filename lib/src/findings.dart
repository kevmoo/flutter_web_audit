import 'wasm_inspector.dart';

/// Whether a finding is actionable by the application owner or reflects an
/// upstream Flutter/Dart/browser platform rough edge.
enum FindingOwner { app, platform }

/// Severity level for Tier 0 static audit findings.
enum FindingSeverity { ok, info, warn, fail }

/// Four-level HTTP caching header health posture for Tier 0 static audits.
enum CachingPosture { optimal, optimizable, suboptimal, broken }

/// Functional category for structured audit findings.
enum FindingCategory {
  a11y,
  boot,
  build,
  caching,
  compression,
  fonts,
  headers,
  http,
  ime,
  metadata,
  network,
  performance,
  runtime,
  size,
  sourcemaps,
  wasm,
  wrapper,
}

/// Canonical typed identifier for every check rule and audit finding.
enum FindingId {
  // URL check / HTTP caching & protocol rules (`UrlChecker`).
  indexCacheHeader('F-01', FindingCategory.caching),
  bootstrapCacheHeader('F-02', FindingCategory.caching),
  hashedAssetCacheHeader('F-03', FindingCategory.caching),
  hashedManifestCacheHeader('F-04', FindingCategory.caching),
  spaRewritePoisoning('F-05', FindingCategory.caching),
  negativeCache404('F-06', FindingCategory.caching),
  mutableAssetCacheHeader('F-07', FindingCategory.caching),
  precacheManifestIntegrity('F-08', FindingCategory.caching),
  firebaseFastlyCachePass('F-12', FindingCategory.caching),
  revalidationValidators('R-01', FindingCategory.caching),
  conditionalRevalidation304('R-02', FindingCategory.caching),
  wasmMimeType('M-01', FindingCategory.http),
  javascriptMimeType('M-02', FindingCategory.http),
  payloadCompression('C-01', FindingCategory.compression),
  varyAcceptEncoding('C-02', FindingCategory.caching),
  wasmBuildTarget('W-01', FindingCategory.build),

  // Caching header scale summaries (`CachingHeaderGrader`).
  cachingOk('CH-OK', FindingCategory.caching),
  unhashedContent('CH-01', FindingCategory.caching),
  hostLockedCacheControl('CH-HOST-01', FindingCategory.caching),

  // Tier 0 static audit findings (`StaticAuditor`).
  landingHttpError('HTTP-01', FindingCategory.http),
  wrapperIframeEmbed('WR-01', FindingCategory.wrapper),
  cloudflareRocketLoader('WR-02', FindingCategory.wrapper),
  wrapperNeedsTier1('WR-03', FindingCategory.wrapper),
  externalCdnCanvasKit('CK-01', FindingCategory.build),
  missingCoopCoep('HD-01', FindingCategory.headers),
  skwasmForcedSingleThreaded('HD-02', FindingCategory.headers),
  missingHtmlLang('A11Y-HTML-01', FindingCategory.a11y),
  viewportZoomRestriction('A11Y-HTML-02', FindingCategory.a11y),
  missingGstaticPreconnect('NET-01', FindingCategory.network),
  defaultTemplateMetadata('META-01', FindingCategory.metadata),
  largeMainWasmPayload('SZ-01', FindingCategory.size),
  uncompressedSelfHostedEngine('SZ-02', FindingCategory.size),
  unusedLocalCanvasKit('SZ-03', FindingCategory.size),
  invalidWasmBinary('WI-00', FindingCategory.wasm),
  unstrippedWasmNameSection('WI-01', FindingCategory.wasm),
  missingJsStringBuiltins('WI-02', FindingCategory.wasm),
  wasmJsTagExceptions('WI-03', FindingCategory.wasm),
  embeddedWasmFonts('WI-04', FindingCategory.wasm),
  embeddedWasmBase64Blobs('WI-05', FindingCategory.wasm),
  embeddedWasmSvgPaths('WI-06', FindingCategory.wasm),
  embeddedWasmSyntaxGrammar('WI-07', FindingCategory.wasm),
  largeAppWasmStrings('WI-08', FindingCategory.wasm),
  engineWasmUnicodeTables('WI-09', FindingCategory.wasm),
  heavyEagerFontManifest('FN-01', FindingCategory.fonts),
  publicSourceMaps('SM-01', FindingCategory.sourcemaps),

  // Tier 1 live Chrome CDP probe findings (`CdpProbe`).
  probeWrapperResolved('PR-WR-01', FindingCategory.wrapper),
  probeFlutterBootTimeout('PR-BOOT-01', FindingCategory.boot),
  probeMainThreadLongTasks('PR-BOOT-02', FindingCategory.performance),
  probeSoftwareWebGl('PR-BOOT-03', FindingCategory.runtime),
  probeConsoleErrors('PR-BOOT-04', FindingCategory.runtime),
  probeFailedRequests('PR-BOOT-05', FindingCategory.network),
  probeSkwasmSingleThreaded('PR-RT-01', FindingCategory.runtime),
  probeDuplicateFontFetches('PR-NET-01', FindingCategory.fonts),
  probeDuplicateAssetFetches('PR-NET-02', FindingCategory.network),
  probeLargeNonCodeAssets('PR-NET-03', FindingCategory.network),
  probeExcessive304Revalidations('PR-CH-01', FindingCategory.caching),
  probeUncachedWarmPayloads('PR-CH-02', FindingCategory.caching),
  probeWarmCacheOk('PR-CH-OK', FindingCategory.caching),
  probeKeyboardFocusTrap('PR-A11Y-01', FindingCategory.a11y),
  probeStutteredA11yLabels('PR-A11Y-02', FindingCategory.a11y),
  probeUnlabeledInputs('PR-A11Y-03', FindingCategory.a11y),
  probeMissingHeadingRole('PR-A11Y-04', FindingCategory.a11y),
  probeRootWrappingMenubar('PR-A11Y-05', FindingCategory.a11y),
  probeSilentReparentBlur('PR-A11Y-06', FindingCategory.a11y),
  probeM3FocusContrastCeiling('PR-A11Y-07', FindingCategory.a11y),
  probeFocusContrastLow('PR-A11Y-08', FindingCategory.a11y),
  probeFocusSamplingSkipped('PR-A11Y-09', FindingCategory.a11y),
  probeUnlabeledInteractive('PR-A11Y-10', FindingCategory.a11y),
  probeSmallHitTarget('PR-A11Y-11', FindingCategory.a11y),
  probeFocusContrastOk('PR-A11Y-FOCUS-OK', FindingCategory.a11y),
  probeOffscreenImeTrap('PR-IME-01', FindingCategory.ime);

  const FindingId(this.code, this.category);

  /// Stable wire/CLI identifier (e.g., `'HD-01'`, `'PR-RT-01'`, `'F-06'`).
  final String code;

  /// Canonical functional category for this finding.
  final FindingCategory category;

  /// Static finding IDs that this runtime finding supersedes in merged audits.
  Set<FindingId> get supersedes => switch (this) {
    probeSkwasmSingleThreaded => const <FindingId>{missingCoopCoep},
    _ => const <FindingId>{},
  };

  static final Map<String, FindingId> _byCode = <String, FindingId>{
    for (final value in values) value.code: value,
  };

  /// Looks up a [FindingId] by its wire [code], returning `null` if unknown.
  static FindingId? tryParse(String code) => _byCode[code];
}

/// One structured finding emitted by the static auditor or live Chrome probe.
class AuditFinding {
  const AuditFinding({
    required this.id,
    required this.severity,
    required this.owner,
    required this.title,
    required this.detail,
    this.remediation,
    this.upstreamIssue,
    this.impactBytes,
  });

  final FindingId id;
  final FindingSeverity severity;
  final FindingOwner owner;
  FindingCategory get category => id.category;
  final String title;
  final String detail;
  final String? remediation;
  final String? upstreamIssue;

  /// Estimated user download or runtime byte impact (omitted for unfetched
  /// origin artifacts such as unused `canvaskit/` files or `.map` files).
  final int? impactBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'id': id.code,
    'severity': severity.name,
    'owner': owner.name,
    'category': category.name,
    'title': title,
    'detail': detail,
    if (remediation != null) 'remediation': remediation,
    if (upstreamIssue != null) 'upstream_issue': upstreamIssue,
    if (impactBytes != null) 'impact_bytes': impactBytes,
  };
}

/// Decoded and compressed wire sizes for a key web payload artifact.
class PayloadSizeEntry {
  const PayloadSizeEntry({
    required this.path,
    required this.kind,
    this.decodedBytes,
    this.gzipWireBytes,
    this.brotliWireBytes,
    this.brotliEncoding,
  });

  final String path;
  final String kind;
  final int? decodedBytes;
  final int? gzipWireBytes;
  final int? brotliWireBytes;
  final String? brotliEncoding;

  Map<String, Object?> toJson() => <String, Object?>{
    'path': path,
    'kind': kind,
    if (decodedBytes != null) 'decoded_bytes': decodedBytes,
    if (gzipWireBytes != null) 'gzip_wire_bytes': gzipWireBytes,
    if (brotliWireBytes != null) 'brotli_wire_bytes': brotliWireBytes,
    if (brotliEncoding != null) 'brotli_encoding': brotliEncoding,
  };
}

/// Summary of parsed `_flutter.buildConfig` and runtime bootstrap settings.
class BuildConfigSummary {
  const BuildConfigSummary({
    this.engineRevision,
    required this.compileTargets,
    required this.renderers,
    required this.hasDart2Wasm,
    required this.hasDart2Js,
    this.useLocalCanvasKit,
    this.canvasKitBaseUrl,
    this.wasmHashesCount = 0,
    this.deferredWasmSplitDetected = false,
    this.deferredWasmHints = const <String>[],
    this.forceSingleThreadedSkwasm = false,
    this.usesContentHash = false,
  });

  final String? engineRevision;
  final List<String> compileTargets;
  final List<String> renderers;
  final bool hasDart2Wasm;
  final bool hasDart2Js;
  final bool? useLocalCanvasKit;
  final String? canvasKitBaseUrl;
  final int wasmHashesCount;
  final bool deferredWasmSplitDetected;
  final List<String> deferredWasmHints;
  final bool forceSingleThreadedSkwasm;
  final bool usesContentHash;

  /// Whether Flutter's default `gstatic.com` CanvasKit/Skwasm CDN is expected
  /// to serve engine runtimes at boot (no local `useLocalCanvasKit: true` and
  /// no non-`gstatic.com` `canvasKitBaseUrl`).
  bool get usesGstaticCanvasKitCdn {
    if (useLocalCanvasKit == true) return false;
    final customUrl = canvasKitBaseUrl;
    if (customUrl != null) {
      final host = Uri.tryParse(customUrl)?.host.toLowerCase() ?? '';
      return host == 'gstatic.com' || host.endsWith('.gstatic.com');
    }
    return engineRevision != null;
  }

  Map<String, Object?> toJson() => <String, Object?>{
    if (engineRevision != null) 'engine_revision': engineRevision,
    'compile_targets': compileTargets,
    'renderers': renderers,
    'has_dart2wasm': hasDart2Wasm,
    'has_dart2js': hasDart2Js,
    if (useLocalCanvasKit != null) 'use_local_canvaskit': useLocalCanvasKit,
    if (canvasKitBaseUrl != null) 'canvaskit_base_url': canvasKitBaseUrl,
    if (wasmHashesCount > 0) 'wasm_hashes_count': wasmHashesCount,
    'deferred_wasm_split_detected': deferredWasmSplitDetected,
    if (deferredWasmHints.isNotEmpty)
      'deferred_wasm_hints': deferredWasmHints.take(5).toList(),
    'force_single_threaded_skwasm': forceSingleThreadedSkwasm,
    'uses_content_hash': usesContentHash,
  };
}

/// Cross-origin isolation and platform headers observed on the landing page.
class SecurityHeadersSummary {
  const SecurityHeadersSummary({
    required this.detectedPlatform,
    this.coop,
    this.coep,
    required this.crossOriginIsolated,
  });

  final String detectedPlatform;
  final String? coop;
  final String? coep;
  final bool crossOriginIsolated;

  Map<String, Object?> toJson() => <String, Object?>{
    'detected_platform': detectedPlatform,
    if (coop != null) 'coop': coop,
    if (coep != null) 'coep': coep,
    'cross_origin_isolated': crossOriginIsolated,
  };
}

/// Summary of `FontManifest.json` eager font assets and sizes.
class FontAuditSummary {
  const FontAuditSummary({
    required this.manifestPath,
    required this.familyCount,
    required this.fontAssetCount,
    required this.probedFontCount,
    required this.totalWireBytes,
    this.wireEncoding = 'none',
    required this.embeddedTtfCount,
    required this.sampleAssets,
  });

  final String manifestPath;
  final int familyCount;
  final int fontAssetCount;
  final int probedFontCount;
  final int totalWireBytes;
  final String wireEncoding;
  final int embeddedTtfCount;
  final List<String> sampleAssets;

  /// Brotli wire bytes when all probed fonts were served with `br`; otherwise
  /// `0`. Prefer [totalWireBytes] and [wireEncoding].
  int get totalBrotliBytes => wireEncoding == 'br' ? totalWireBytes : 0;

  Map<String, Object?> toJson() => <String, Object?>{
    'manifest_path': manifestPath,
    'family_count': familyCount,
    'font_asset_count': fontAssetCount,
    'probed_font_count': probedFontCount,
    'total_wire_bytes': totalWireBytes,
    'wire_encoding': wireEncoding,
    'embedded_ttf_count': embeddedTtfCount,
    if (sampleAssets.isNotEmpty) 'sample_assets': sampleAssets.take(6).toList(),
  };
}

/// Result of verifying a `sourceMappingURL` target via `HEAD`.
class SourceMapProbe {
  const SourceMapProbe({
    required this.artifactPath,
    required this.sourceMappingUrl,
    required this.resolvedUrl,
    required this.reachable,
    this.statusCode,
    this.contentLengthBytes,
    this.leaksLocalPaths = false,
    this.leakedPathPrefix,
  });

  final String artifactPath;
  final String sourceMappingUrl;
  final String resolvedUrl;
  final bool reachable;
  final int? statusCode;
  final int? contentLengthBytes;
  final bool leaksLocalPaths;
  final String? leakedPathPrefix;

  Map<String, Object?> toJson() => <String, Object?>{
    'artifact_path': artifactPath,
    'source_mapping_url': sourceMappingUrl,
    'resolved_url': resolvedUrl,
    'reachable': reachable,
    if (statusCode != null) 'status_code': statusCode,
    if (contentLengthBytes != null) 'content_length_bytes': contentLengthBytes,
    if (leaksLocalPaths) 'leaks_local_paths': true,
    if (leakedPathPrefix != null) 'leaked_path_prefix': leakedPathPrefix,
  };
}

/// Complete Tier 0 static audit report.
class StaticAuditReport {
  const StaticAuditReport({
    required this.url,
    required this.finalUrl,
    required this.wrapperKind,
    required this.needsTier1WrapperResolution,
    this.wrapperDetails,
    this.buildConfig,
    required this.headers,
    this.cachingPosture,
    this.payloadSizes = const <PayloadSizeEntry>[],
    this.wasmInspection,
    this.fontAudit,
    this.sourceMaps = const <SourceMapProbe>[],
    required this.findings,
  });

  final String url;
  final String finalUrl;
  final String wrapperKind;
  final bool needsTier1WrapperResolution;
  final Map<String, Object?>? wrapperDetails;
  final BuildConfigSummary? buildConfig;
  final SecurityHeadersSummary headers;
  final CachingPosture? cachingPosture;
  final List<PayloadSizeEntry> payloadSizes;
  final WasmInspectionResult? wasmInspection;
  final FontAuditSummary? fontAudit;
  final List<SourceMapProbe> sourceMaps;
  final List<AuditFinding> findings;

  bool get hasFailures => hasFindingSeverity(findings, FindingSeverity.fail);

  bool get hasWarnings => hasFindingSeverity(findings, FindingSeverity.warn);

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    if (finalUrl != url) 'final_url': finalUrl,
    'wrapper_kind': wrapperKind,
    'needs_tier1_wrapper_resolution': needsTier1WrapperResolution,
    if (wrapperDetails != null) 'wrapper_details': wrapperDetails,
    if (buildConfig != null) 'build_config': buildConfig!.toJson(),
    'headers': headers.toJson(),
    if (cachingPosture != null) 'caching_posture': cachingPosture!.name,
    if (payloadSizes.isNotEmpty)
      'payload_sizes': payloadSizes
          .map((PayloadSizeEntry e) => e.toJson())
          .toList(),
    if (wasmInspection != null) 'wasm_inspection': wasmInspection!.toJson(),
    if (fontAudit != null) 'font_audit': fontAudit!.toJson(),
    if (sourceMaps.isNotEmpty)
      'source_maps': sourceMaps.map((SourceMapProbe s) => s.toJson()).toList(),
    'findings': findings.map((AuditFinding f) => f.toJson()).toList(),
    'summary': buildFindingsSummary(findings),
  };
}

/// Returns `true` if any entry in [findings] has [severity].
bool hasFindingSeverity(
  List<AuditFinding> findings,
  FindingSeverity severity,
) => findings.any((AuditFinding f) => f.severity == severity);

/// Builds the standard JSON `summary` map for [findings].
Map<String, int> buildFindingsSummary(List<AuditFinding> findings) {
  final app = _countActionableByOwner(findings, FindingOwner.app);
  final platform = _countActionableByOwner(findings, FindingOwner.platform);
  return <String, int>{
    'total_findings': findings.length,
    'actionable_findings': app + platform,
    'fail': _countSeverity(findings, FindingSeverity.fail),
    'warn': _countSeverity(findings, FindingSeverity.warn),
    'info': _countSeverity(findings, FindingSeverity.info),
    'ok': _countSeverity(findings, FindingSeverity.ok),
    'app_findings': app,
    'platform_findings': platform,
  };
}

int _countSeverity(List<AuditFinding> findings, FindingSeverity severity) =>
    findings.where((AuditFinding f) => f.severity == severity).length;

int _countActionableByOwner(List<AuditFinding> findings, FindingOwner owner) =>
    findings
        .where(
          (AuditFinding f) =>
              f.owner == owner && f.severity != FindingSeverity.ok,
        )
        .length;
