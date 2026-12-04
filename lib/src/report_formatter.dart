import 'dart:convert';

import 'audit_report.dart';
import 'cdp_probe.dart';
import 'findings.dart';
import 'wasm_inspector.dart';

/// Formats Tier 0 ([StaticAuditReport]), Tier 1 ([ProbeReport]), and combined
/// ([AuditReport]) results as compact JSON or owner-split Markdown scorecards.
final class ReportFormatter {
  const ReportFormatter._();

  /// Encodes [report] as compact single-line JSON for agent/CI consumption.
  static String formatJson(StaticAuditReport report) =>
      jsonEncode(report.toJson());

  /// Encodes a Tier 1 [ProbeReport] as compact single-line JSON.
  static String formatProbeJson(ProbeReport report) =>
      jsonEncode(report.toJson());

  /// Encodes a combined [AuditReport] as compact single-line JSON.
  static String formatAuditJson(AuditReport report) =>
      jsonEncode(report.toJson());

  /// Formats [report] as a readable Markdown scorecard split into
  /// **App-Actionable Wins** and **Platform Rough Edges**.
  static String formatMarkdown(StaticAuditReport report) {
    final buf = StringBuffer()
      ..writeln('# Flutter Web Static Audit')
      ..writeln()
      ..writeln('- **URL**: ${report.finalUrl}')
      ..writeln('- **Wrapper**: `${report.wrapperKind}`')
      ..writeln('- **Platform**: `${report.headers.detectedPlatform}`')
      ..writeln(
        '- **Cross-Origin Isolated (COOP/COEP)**: '
        '${report.headers.crossOriginIsolated ? 'yes' : 'no'}',
      );
    _writeCachingPosture(buf, report.cachingPosture);

    if (report.needsTier1WrapperResolution) {
      buf
        ..writeln()
        ..writeln(
          '> [!NOTE]\n'
          '>\n'
          '> Non-standalone wrapper detected; escalate to Tier 1 Chrome CDP '
          'to resolve the embedded Flutter app.',
        );
    }

    _writeStaticDetails(buf, report);
    _writeOwnerSplitFindings(buf, report.findings);
    return buf.toString();
  }

  /// Formats a Tier 1 [ProbeReport] as an owner-split Markdown scorecard.
  static String formatProbeMarkdown(ProbeReport report) {
    final buf = StringBuffer()
      ..writeln('# Flutter Web Runtime Probe')
      ..writeln();
    _writeProbeHeader(buf, report);
    _writeProbeDetails(buf, report);
    _writeOwnerSplitFindings(buf, report.findings);
    return buf.toString();
  }

  /// Formats a combined Tier 0 + Tier 1 [AuditReport] as an owner-split
  /// Markdown scorecard.
  static String formatAuditMarkdown(AuditReport report) {
    final staticReport = report.effectiveStaticReport;
    final probe = report.probeReport;
    final buf = StringBuffer()
      ..writeln('# Flutter Web Full Audit')
      ..writeln()
      ..writeln('- **URL**: ${report.url}')
      ..writeln('- **Platform**: `${staticReport.headers.detectedPlatform}`')
      ..writeln('- **Wrapper**: `${report.staticReport.wrapperKind}`');
    _writeCachingPosture(buf, staticReport.cachingPosture);
    if (report.resolvedStaticReport != null) {
      buf.writeln(
        '- **Resolved Wrapper Target**: '
        '${report.resolvedStaticReport!.finalUrl}',
      );
    }
    _writeProbeHeader(buf, probe, includeUrl: false);
    _writeStaticDetails(buf, staticReport);
    _writeProbeDetails(buf, probe);
    _writeOwnerSplitFindings(buf, report.findings);
    return buf.toString();
  }

  static void _writeCachingPosture(StringBuffer buf, CachingPosture? posture) {
    if (posture == null) return;
    buf.writeln('- **Caching Posture**: `${posture.name}`');
  }

  static void _writeStaticDetails(StringBuffer buf, StaticAuditReport report) {
    _writeBuildConfig(buf, report.buildConfig);
    _writePayloadSizes(buf, report.payloadSizes);
    _writeWasmSummary(buf, report.wasmInspection);
    _writeFontSummary(buf, report.fontAudit);
  }

  static void _writeProbeHeader(
    StringBuffer buf,
    ProbeReport report, {
    bool includeUrl = true,
  }) {
    final rt = report.runtime;
    if (includeUrl) {
      buf.writeln('- **URL**: ${report.finalUrl}');
    }
    if (report.detectedIframeUrl != null) {
      final status = report.followedIframe ? 'followed' : 'not followed';
      buf.writeln(
        '- **Detected Wrapper Iframe**: ${report.detectedIframeUrl} ($status)',
      );
    }
    buf
      ..writeln('- **Flutter Ready**: ${report.flutterReady ? 'yes' : 'no'}')
      ..writeln(
        '- **Viewport**: ${report.viewportWidth}x${report.viewportHeight}',
      )
      ..writeln(
        '- **Runtime**: `${rt.renderer}` / `${rt.compileTarget}` '
        '(COI: ${rt.crossOriginIsolated ? 'yes' : 'no'})',
      );
    if (rt.webglRenderer != null) {
      final swTag = rt.isSoftwareRenderer ? ' (software renderer)' : '';
      buf.writeln('- **WebGL Renderer**: `${rt.webglRenderer}`$swTag');
    }
    if (rt.isSoftwareRenderer) {
      buf
        ..writeln()
        ..writeln(
          '> [!NOTE]\n'
          '>\n'
          '> Software WebGL rendering detected (SwiftShader/llvmpipe). '
          'Software long-task stalls are downgraded; do not cite headless '
          'frame timings as hardware GPU performance.',
        );
    }
  }

  static void _writeProbeDetails(StringBuffer buf, ProbeReport report) {
    _writeColdBoot(buf, report.coldBoot);
    _writeWarmReload(buf, report.warmReload);
    _writeA11ySummary(buf, report.a11y);
  }

  static void _writeColdBoot(StringBuffer buf, ColdBootMetrics cold) {
    buf
      ..writeln()
      ..writeln('## Cold Boot Metrics')
      ..writeln()
      ..writeln(
        '- **Network**: ${_formatBytes(cold.wireBytes)} across '
        '${cold.requestCount} requests (${cold.failedRequestCount} failed)',
      )
      ..writeln(
        '- **Mount Timings**: `<flutter-view>` '
        '${_formatMs(cold.flutterViewMountMs)}, `<canvas>` '
        '${_formatMs(cold.canvasMountMs)}, first post-boot `rAF` '
        '${_formatMs(cold.firstPostBootRafMs)}',
      )
      ..writeln(
        '- **Heaps**: V8 JS ${_formatBytes(cold.jsHeapUsedBytes)}, '
        'Skwasm linear ${_formatBytes(cold.skwasmLinearHeapBytes)}',
      )
      ..writeln(
        '- **Long Tasks (>50ms)**: ${cold.longTaskCount} '
        '(total ${cold.totalLongTaskMs}ms, max ${cold.maxLongTaskMs}ms)',
      )
      ..writeln('- **Console Errors**: ${cold.consoleErrorCount}');
    if (cold.topAssets.isNotEmpty) {
      final topSummary = cold.topAssets
          .take(4)
          .map((TopColdAsset a) {
            final pct = a.percentOfColdBoot != null
                ? ', ${a.percentOfColdBoot}%'
                : '';
            return '`${a.path}` (${_formatBytes(a.wireBytes)}$pct)';
          })
          .join(', ');
      buf.writeln('- **Top Cold Assets**: $topSummary');
    }
  }

  static void _writeWarmReload(StringBuffer buf, WarmReloadMetrics? warm) {
    if (warm == null) return;
    final pct = warm.wireReductionPercent != null
        ? ' (${warm.wireReductionPercent}% reduction)'
        : '';
    buf
      ..writeln()
      ..writeln('## Warm Reload Comparison')
      ..writeln()
      ..writeln(
        '- **Wire Bytes**: ${_formatBytes(warm.coldWireBytes)} cold -> '
        '${_formatBytes(warm.warmWireBytes)} warm$pct',
      )
      ..writeln(
        '- **Cache Breakdown**: ${warm.fromDiskCacheCount} disk cache, '
        '${warm.revalidated304Count} `304` revalidations, '
        '${warm.uncachedNetworkCount} uncached network '
        '(${warm.requestCount} total)',
      )
      ..writeln(
        '- **Warm Timings**: `<flutter-view>` '
        '${_formatMs(warm.flutterViewMountMs)}, first post-boot `rAF` '
        '${_formatMs(warm.firstPostBootRafMs)}',
      );
  }

  static void _writeA11ySummary(StringBuffer buf, A11yProbeSummary a11y) {
    buf
      ..writeln()
      ..writeln('## Accessibility & Keyboard Audit')
      ..writeln()
      ..writeln(
        '- **Semantics Tree**: activated='
        '${a11y.semanticsActivated ? 'yes' : 'no'}, '
        '${a11y.domSemanticsNodeCount} DOM nodes, '
        '${a11y.axNonIgnoredNodeCount}/${a11y.axTreeNodeCount} '
        'non-ignored AX nodes',
      )
      ..writeln(
        '- **Keyboard & Focus**: ${a11y.focusableCount} focusable controls, '
        'keyboard trap=${a11y.keyboardTrapDetected ? 'yes' : 'no'}, '
        'silent reparent blurs=${a11y.silentReparentBlurCount}, '
        'off-screen IME inputs=${a11y.offscreenImeInputs.length}',
      );
    if (a11y.focusContrastSamples.isNotEmpty) {
      _writeFocusContrastSummary(buf, a11y.focusContrastSamples);
    }
  }

  static void _writeFocusContrastSummary(
    StringBuffer buf,
    List<FocusContrastSample> samples,
  ) {
    final measured = samples
        .where((FocusContrastSample s) => !s.skipped)
        .toList();
    final passing = measured
        .where((FocusContrastSample s) => s.passesWcag1411)
        .length;
    buf.writeln(
      '- **Focus Contrast (WCAG 1.4.11)**: $passing/${measured.length} '
      'measured controls >= 3.0:1 (${samples.length - measured.length} '
      'skipped)',
    );
  }

  static void _writeOwnerSplitFindings(
    StringBuffer buf,
    List<AuditFinding> findings,
  ) {
    _writeFindingsSection(
      buf,
      heading: 'App-Actionable Wins',
      findings: _selectByOwner(findings, FindingOwner.app),
    );
    _writeFindingsSection(
      buf,
      heading: 'Platform Rough Edges',
      findings: _selectByOwner(findings, FindingOwner.platform),
    );
  }

  static void _writeBuildConfig(StringBuffer buf, BuildConfigSummary? config) {
    if (config == null) return;
    final targets = config.compileTargets.isEmpty
        ? 'unknown'
        : config.compileTargets.join(', ');
    final renderers = config.renderers.isEmpty
        ? 'unknown'
        : config.renderers.join(', ');
    buf
      ..writeln()
      ..writeln('## Build Configuration')
      ..writeln()
      ..writeln('- **Targets**: $targets')
      ..writeln('- **Renderers**: $renderers')
      ..writeln('- **Content-Hash**: ${config.usesContentHash ? 'yes' : 'no'}');
    if (config.engineRevision != null) {
      buf.writeln('- **Engine Revision**: `${config.engineRevision}`');
    }
    if (config.deferredWasmSplitDetected) {
      buf.writeln('- **Deferred Wasm Splits**: detected');
    }
  }

  static void _writePayloadSizes(
    StringBuffer buf,
    List<PayloadSizeEntry> sizes,
  ) {
    if (sizes.isEmpty) return;
    buf
      ..writeln()
      ..writeln('## Payload Sizes')
      ..writeln()
      ..writeln('| Artifact | Kind | Decoded | Gzip Wire | Brotli Wire |')
      ..writeln('| :--- | :--- | ---: | ---: | ---: |');
    for (final entry in sizes) {
      buf.writeln(
        '| `${entry.path}` | ${entry.kind} | '
        '${_formatBytes(entry.decodedBytes)} | '
        '${_formatBytes(entry.gzipWireBytes)} | '
        '${_formatBytes(entry.brotliWireBytes)} |',
      );
    }
  }

  static void _writeWasmSummary(StringBuffer buf, WasmInspectionResult? wasm) {
    if (wasm == null) return;
    buf
      ..writeln()
      ..writeln('## Wasm Binary Inspection')
      ..writeln()
      ..writeln('- **Valid**: ${wasm.valid ? 'yes' : 'no (${wasm.error})'}')
      ..writeln('- **Decoded Size**: ${_formatBytes(wasm.totalBytes)}')
      ..writeln(
        '- **wasm:js-string Builtins**: '
        '${wasm.usesJsStringBuiltins ? 'yes' : 'no'}',
      )
      ..writeln(
        '- **JS Tag Exception Handling**: '
        '${wasm.usesJsTagExceptionHandling ? 'yes' : 'no'}',
      )
      ..writeln(
        '- **Unstripped Name Section**: '
        '${_formatBytes(wasm.unstrippedNameSectionBytes)}',
      );
    final bloat = wasm.stringBloat;
    final platformNote = bloat.platformTableBytes > 0
        ? ', incl. ${_formatBytes(bloat.platformTableBytes)} engine tables'
        : '';
    buf.writeln(
      '- **String / Data Bloat**: '
      '${bloat.importedStringCount} imported strings '
      '(${_formatBytes(bloat.importedStringBytes)}$platformNote), '
      '${bloat.base64BlobCount} base64 blobs '
      '(${_formatBytes(bloat.base64BlobBytes)}, '
      '${bloat.embeddedTtfCount} embedded TTF/OTF), '
      '${bloat.svgPathCount} inline SVGs '
      '(${_formatBytes(bloat.svgPathBytes)}), '
      '${bloat.grammarClusterCount} grammar clusters',
    );
  }

  static void _writeFontSummary(StringBuffer buf, FontAuditSummary? fonts) {
    if (fonts == null) return;
    final encodingLabel = fonts.wireEncoding == 'none'
        ? 'wire'
        : '${fonts.wireEncoding} wire';
    buf
      ..writeln()
      ..writeln('## Font Manifest')
      ..writeln()
      ..writeln(
        '- **Families / Assets**: ${fonts.familyCount} families, '
        '${fonts.fontAssetCount} font assets '
        '(${_formatBytes(fonts.totalWireBytes)} $encodingLabel across '
        '${fonts.probedFontCount} probed; '
        '${fonts.embeddedTtfCount} embedded in Wasm)',
      );
  }

  static List<AuditFinding> _selectByOwner(
    List<AuditFinding> findings,
    FindingOwner owner,
  ) {
    final selected =
        findings.where((AuditFinding f) => f.owner == owner).toList()
          ..sort(_compareFindings);
    return selected;
  }

  static int _compareFindings(AuditFinding a, AuditFinding b) {
    final sevCmp = _severityRank(a.severity)
        .compareTo(_severityRank(b.severity));
    if (sevCmp != 0) return sevCmp;
    return (b.impactBytes ?? -1).compareTo(a.impactBytes ?? -1);
  }

  static int _severityRank(FindingSeverity severity) => switch (severity) {
    FindingSeverity.fail => 0,
    FindingSeverity.warn => 1,
    FindingSeverity.info => 2,
    FindingSeverity.ok => 3,
  };

  static void _writeFindingsSection(
    StringBuffer buf, {
    required String heading,
    required List<AuditFinding> findings,
  }) {
    buf
      ..writeln()
      ..writeln('## $heading')
      ..writeln();
    if (findings.isEmpty) {
      buf.writeln('- None.');
      return;
    }
    for (final f in findings) {
      final icon = switch (f.severity) {
        FindingSeverity.fail => '❌',
        FindingSeverity.warn => '⚠️',
        FindingSeverity.info => 'ℹ️',
        FindingSeverity.ok => '✅',
      };
      final impact = f.impactBytes != null
          ? ' (${_formatBytes(f.impactBytes)})'
          : '';
      buf.writeln('- $icon **[${f.id.code}] ${f.title}**$impact: ${f.detail}');
      if (f.remediation != null) {
        buf.writeln('  - Remediation: ${f.remediation}');
      }
      if (f.upstreamIssue != null) {
        buf.writeln('  - Upstream: ${f.upstreamIssue}');
      }
    }
  }

  static String _formatBytes(int? bytes) {
    if (bytes == null) return '-';
    if (bytes >= 1024 * 1024) {
      return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MiB';
    }
    if (bytes >= 1024) {
      return '${(bytes / 1024).toStringAsFixed(1)} KiB';
    }
    return '$bytes B';
  }

  static String _formatMs(int? ms) => ms == null ? '-' : '${ms}ms';
}
