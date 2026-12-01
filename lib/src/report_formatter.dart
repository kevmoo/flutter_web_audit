import 'dart:convert';

import 'findings.dart';
import 'wasm_inspector.dart';

/// Formats a [StaticAuditReport] as compact JSON or a human Markdown scorecard.
class ReportFormatter {
  const ReportFormatter._();

  /// Encodes [report] as compact single-line JSON for agent/CI consumption.
  static String formatJson(StaticAuditReport report) =>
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

    if (report.needsTier1WrapperResolution) {
      buf
        ..writeln()
        ..writeln(
          '> [!NOTE]\n'
          '> Non-standalone wrapper detected; escalate to Tier 1 Chrome CDP '
          'to resolve the embedded Flutter app.',
        );
    }

    _writeBuildConfig(buf, report.buildConfig);
    _writePayloadSizes(buf, report.payloadSizes);
    _writeWasmSummary(buf, report.wasmInspection);
    _writeFontSummary(buf, report.fontAudit);
    _writeFindingsSection(
      buf,
      heading: 'App-Actionable Wins',
      findings: _selectByOwner(report.findings, FindingOwner.app),
    );
    _writeFindingsSection(
      buf,
      heading: 'Platform Rough Edges',
      findings: _selectByOwner(report.findings, FindingOwner.platform),
    );
    return buf.toString();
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
    buf.writeln(
      '- **String / Data Bloat**: '
      '${bloat.importedStringCount} imported strings '
      '(${_formatBytes(bloat.importedStringBytes)}), '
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
    buf
      ..writeln()
      ..writeln('## Font Manifest')
      ..writeln()
      ..writeln(
        '- **Families / Assets**: ${fonts.familyCount} families, '
        '${fonts.fontAssetCount} font assets '
        '(${_formatBytes(fonts.totalBrotliBytes)} Brotli across '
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
      buf.writeln('- $icon **[${f.id}] ${f.title}**$impact: ${f.detail}');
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
}
