import 'cdp_probe.dart';
import 'findings.dart';

/// Combined Tier 0 (`static`) + Tier 1 (`probe`) audit report produced by
/// `flutter_web_audit audit`.
final class const AuditReport({
  required final String url,
  required final StaticAuditReport staticReport,

  /// Optional follow-up Tier 0 static report when Tier 0 detected a wrapper and
  /// Tier 1 followed a same-origin `<iframe>` to the standalone Flutter app.
  final StaticAuditReport? resolvedStaticReport,
  required final ProbeReport probeReport,
}) {
  /// The primary static report representing the standalone Flutter host,
  /// preferring [resolvedStaticReport] when wrapper resolution succeeded.
  StaticAuditReport get effectiveStaticReport =>
      resolvedStaticReport ?? staticReport;

  /// All findings combined across Tier 0 and Tier 1.
  ///
  /// Any static finding superseded by a Tier 1 runtime finding (via
  /// [FindingId.supersedes]) is omitted from the merged list while remaining
  /// intact under `static_audit`.
  List<AuditFinding> get findings {
    final suppressed = <FindingId>{
      for (final f in probeReport.findings) ...f.id.supersedes,
    };
    bool keep(AuditFinding f) => !suppressed.contains(f.id);
    return <AuditFinding>[
      ...staticReport.findings.where(keep),
      ...?resolvedStaticReport?.findings.where(keep),
      ...probeReport.findings,
    ];
  }

  bool get hasFailures => hasFindingSeverity(findings, FindingSeverity.fail);

  bool get hasWarnings => hasFindingSeverity(findings, FindingSeverity.warn);

  Map<String, Object?> toJson() {
    final allFindings = findings;
    return <String, Object?>{
      'url': url,
      'resolved_wrapper_url': ?resolvedStaticReport?.finalUrl,
      'static_audit': staticReport.toJson(),
      'resolved_static_audit': ?resolvedStaticReport?.toJson(),
      'probe_audit': probeReport.toJson(),
      'findings': allFindings.map((AuditFinding f) => f.toJson()).toList(),
      'summary': buildFindingsSummary(allFindings),
    };
  }
}
