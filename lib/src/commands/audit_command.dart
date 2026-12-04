import 'package:args/command_runner.dart';

import '../audit_report.dart';
import '../cdp_probe.dart';
import '../findings.dart';
import '../report_formatter.dart';
import '../static_auditor.dart';
import 'cli_args.dart';

/// Umbrella command running Tier 0 `static` followed by Tier 1 `probe`,
/// automatically following detected same-origin wrapper `<iframe>` targets.
final class AuditCommand extends Command<void> {
  AuditCommand() {
    addTier1ProbeOptions(argParser);
    addStaticAuditFlags(argParser);
  }

  @override
  String get name => 'audit';

  @override
  String get description =>
      'Run Tier 0 static audit followed by Tier 1 Chrome CDP probe '
      '(auto-following wrapper iframes).';

  @override
  Future<void> run() async {
    final results = argResults!;
    final targetUri = resolveTargetUriOrThrow(this);
    final probeOptions = parseCdpProbeOptions(this);
    final asJson = results['json']! as bool;

    await runAuditCommand(() async {
      final auditor = buildStaticAuditor(
        results,
        timeout: probeOptions.timeout,
      );
      try {
        final report = await _executeAudit(
          targetUri: targetUri,
          auditor: auditor,
          probeOptions: probeOptions,
        );
        final output = asJson
            ? ReportFormatter.formatAuditJson(report)
            : ReportFormatter.formatAuditMarkdown(report);
        return (output: output, hasFailures: report.hasFailures);
      } finally {
        auditor.close();
      }
    });
  }

  Future<AuditReport> _executeAudit({
    required Uri targetUri,
    required StaticAuditor auditor,
    required CdpProbeOptions probeOptions,
  }) async {
    final staticReport = await auditor.audit(targetUri.toString());
    final probeReport = await CdpProbe.run(targetUri, options: probeOptions);
    final resolvedStaticReport = await _maybeAuditResolvedWrapper(
      auditor: auditor,
      staticReport: staticReport,
      probeReport: probeReport,
    );
    return AuditReport(
      url: targetUri.toString(),
      staticReport: staticReport,
      resolvedStaticReport: resolvedStaticReport,
      probeReport: probeReport,
    );
  }

  Future<StaticAuditReport?> _maybeAuditResolvedWrapper({
    required StaticAuditor auditor,
    required StaticAuditReport staticReport,
    required ProbeReport probeReport,
  }) async {
    if (!staticReport.needsTier1WrapperResolution) return null;
    final iframeUrl = probeReport.detectedIframeUrl;
    if (!probeReport.followedIframe || iframeUrl == null) return null;
    if (iframeUrl == staticReport.finalUrl) return null;
    return auditor.audit(iframeUrl);
  }
}
