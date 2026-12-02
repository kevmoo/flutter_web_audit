import 'dart:io';

import 'package:args/command_runner.dart';

import '../audit_report.dart';
import '../cdp_probe.dart';
import '../chrome_cdp.dart';
import '../findings.dart';
import '../http_fetcher.dart';
import '../report_formatter.dart';
import '../static_auditor.dart';
import 'cli_args.dart';

/// Umbrella command running Tier 0 `static` followed by Tier 1 `probe`,
/// automatically following detected same-origin wrapper `<iframe>` targets.
class AuditCommand extends Command<void> {
  AuditCommand() {
    addTier1ProbeOptions(argParser);
    argParser
      ..addFlag(
        'content-hash',
        help:
            'Enforce strict --web-content-hash checks even if unhashed '
            'entrypoints are served.',
      )
      ..addFlag(
        'wasm',
        defaultsTo: true,
        help:
            'Require a WebAssembly (dart2wasm) build target in '
            'flutter_bootstrap.js.',
      );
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
    final viewport = parseViewportOrThrow(this);
    final timeoutSeconds = parseTimeoutSecondsOrThrow(this);
    final asJson = results['json']! as bool;
    final allowPrivateIps = results['allow-private-ips']! as bool;
    final timeout = Duration(seconds: timeoutSeconds);

    final auditor = StaticAuditor(
      requireWasm: results['wasm']! as bool,
      strictContentHash: results['content-hash']! as bool,
      allowPrivateIps: allowPrivateIps,
      timeout: timeout,
    );
    final probeOptions = CdpProbeOptions(
      width: viewport.width,
      height: viewport.height,
      warm: results['warm']! as bool,
      a11yFocus: results['a11y-focus']! as bool,
      allowPrivateIps: allowPrivateIps,
      chromeBinary: results['chrome-binary'] as String?,
      timeout: timeout,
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
      stdout.writeln(output);
      if (report.hasFailures) {
        exitCode = 1;
      }
    } on SsrfBlockedException catch (e) {
      stderr.writeln('Error: $e');
      exitCode = 1;
    } on ChromeLaunchException catch (e) {
      stderr.writeln('Error: $e');
      exitCode = 1;
    } on HttpFetchException catch (e) {
      stderr.writeln('Error: $e');
      exitCode = 1;
    } finally {
      auditor.close();
    }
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
