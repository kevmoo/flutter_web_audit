import 'wasm_inspector.dart';

/// Whether a finding is actionable by the application owner or reflects an
/// upstream Flutter/Dart/browser platform rough edge.
enum FindingOwner { app, platform }

/// Severity level for Tier 0 static audit findings.
enum FindingSeverity { ok, info, warn, fail }

/// Four-level HTTP caching header health posture for Tier 0 static audits.
enum CachingPosture { optimal, optimizable, suboptimal, broken }

/// One structured finding emitted by the Tier 0 static auditor.
class AuditFinding {
  const AuditFinding({
    required this.id,
    required this.severity,
    required this.owner,
    required this.category,
    required this.title,
    required this.detail,
    this.remediation,
    this.upstreamIssue,
    this.impactBytes,
  });

  final String id;
  final FindingSeverity severity;
  final FindingOwner owner;
  final String category;
  final String title;
  final String detail;
  final String? remediation;
  final String? upstreamIssue;

  /// Estimated user download or runtime byte impact (omitted for unfetched
  /// origin artifacts such as unused `canvaskit/` files or `.map` files).
  final int? impactBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'id': id,
    'severity': severity.name,
    'owner': owner.name,
    'category': category,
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

  bool get hasFailures =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.fail);

  bool get hasWarnings =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.warn);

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
