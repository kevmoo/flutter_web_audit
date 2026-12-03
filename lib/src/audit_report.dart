import 'cdp_probe.dart';
import 'findings.dart';

/// Combined Tier 0 (`static`) + Tier 1 (`probe`) audit report produced by
/// `flutter_web_audit audit`.
class AuditReport {
  const AuditReport({
    required this.url,
    required this.staticReport,
    this.resolvedStaticReport,
    required this.probeReport,
  });

  final String url;
  final StaticAuditReport staticReport;

  /// Optional follow-up Tier 0 static report when Tier 0 detected a wrapper and
  /// Tier 1 followed a same-origin `<iframe>` to the standalone Flutter app.
  final StaticAuditReport? resolvedStaticReport;

  final ProbeReport probeReport;

  /// The primary static report representing the standalone Flutter host,
  /// preferring [resolvedStaticReport] when wrapper resolution succeeded.
  StaticAuditReport get effectiveStaticReport =>
      resolvedStaticReport ?? staticReport;

  /// All findings combined across Tier 0 and Tier 1.
  ///
  /// When Tier 1 confirms Skwasm is running single-threaded (`PR-RT-01`), the
  /// static header-only duplicate (`HD-01`) is omitted from the merged list
  /// while remaining intact under `static_audit`.
  List<AuditFinding> get findings {
    final suppressStaticHd01 = probeReport.findings.any(
      (AuditFinding f) => f.id == 'PR-RT-01',
    );
    return <AuditFinding>[
      for (final f in staticReport.findings)
        if (!suppressStaticHd01 || f.id != 'HD-01') f,
      if (resolvedStaticReport != null)
        for (final f in resolvedStaticReport!.findings)
          if (!suppressStaticHd01 || f.id != 'HD-01') f,
      ...probeReport.findings,
    ];
  }

  bool get hasFailures =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.fail);

  bool get hasWarnings =>
      findings.any((AuditFinding f) => f.severity == FindingSeverity.warn);

  Map<String, Object?> toJson() {
    final allFindings = findings;
    return <String, Object?>{
      'url': url,
      if (resolvedStaticReport != null)
        'resolved_wrapper_url': resolvedStaticReport!.finalUrl,
      'static_audit': staticReport.toJson(),
      if (resolvedStaticReport != null)
        'resolved_static_audit': resolvedStaticReport!.toJson(),
      'probe_audit': probeReport.toJson(),
      'findings': allFindings.map((AuditFinding f) => f.toJson()).toList(),
      'summary': _buildSummary(allFindings),
    };
  }

  static Map<String, int> _buildSummary(List<AuditFinding> allFindings) {
    final app = _countActionableByOwner(allFindings, FindingOwner.app);
    final platform = _countActionableByOwner(
      allFindings,
      FindingOwner.platform,
    );
    return <String, int>{
      'total_findings': allFindings.length,
      'actionable_findings': app + platform,
      'fail': _countSeverity(allFindings, FindingSeverity.fail),
      'warn': _countSeverity(allFindings, FindingSeverity.warn),
      'info': _countSeverity(allFindings, FindingSeverity.info),
      'ok': _countSeverity(allFindings, FindingSeverity.ok),
      'app_findings': app,
      'platform_findings': platform,
    };
  }

  static int _countSeverity(
    List<AuditFinding> allFindings,
    FindingSeverity severity,
  ) => allFindings.where((AuditFinding f) => f.severity == severity).length;

  static int _countActionableByOwner(
    List<AuditFinding> allFindings,
    FindingOwner owner,
  ) => allFindings
      .where(
        (AuditFinding f) =>
            f.owner == owner && f.severity != FindingSeverity.ok,
      )
      .length;
}
