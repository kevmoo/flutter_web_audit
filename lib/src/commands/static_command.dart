import 'package:args/command_runner.dart';

import '../report_formatter.dart';
import 'cli_args.dart';

/// Tier 0 static HTTP, caching, Wasm binary, and manifest audit command.
final class StaticCommand extends Command<void> {
  @override
  String get name => 'static';

  @override
  String get description =>
      'Tier 0 static HTTP, Wasm binary, and manifest audit (no browser).';

  StaticCommand() {
    addCommonAuditOptions(
      argParser,
      defaultTimeout: '15',
      timeoutHelp: 'Per-request HTTP timeout in seconds.',
      allowPrivateIpsHelp:
          'Allow auditing loopback, private, and link-local IP addresses '
          '(disabled by default for SSRF protection).',
    );
    addStaticAuditFlags(argParser);
  }

  @override
  Future<void> run() async {
    final targetUri = resolveTargetUriOrThrow(this);
    final timeoutSeconds = parseTimeoutSecondsOrThrow(this);
    final results = argResults!;
    final asJson = results['json']! as bool;

    await runAuditCommand(() async {
      final auditor = buildStaticAuditor(
        results,
        timeout: Duration(seconds: timeoutSeconds),
      );
      try {
        final report = await auditor.audit(targetUri.toString());
        final output = asJson
            ? ReportFormatter.formatJson(report)
            : ReportFormatter.formatMarkdown(report);
        return (output: output, hasFailures: report.hasFailures);
      } finally {
        auditor.close();
      }
    });
  }
}
