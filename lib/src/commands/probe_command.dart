import 'package:args/command_runner.dart';

import '../cdp_probe.dart';
import '../report_formatter.dart';
import 'cli_args.dart';

/// Tier 1 headless Chrome CDP runtime, boot-timing, and accessibility probe.
final class ProbeCommand extends Command<void> {
  ProbeCommand() {
    addTier1ProbeOptions(argParser);
  }

  @override
  String get name => 'probe';

  @override
  String get description =>
      'Tier 1 headless Chrome CDP runtime, boot-timing, and accessibility '
      'probe.';

  @override
  Future<void> run() async {
    final targetUri = resolveTargetUriOrThrow(this);
    final options = parseCdpProbeOptions(this);
    final asJson = argResults!['json']! as bool;

    await runAuditCommand(() async {
      final report = await CdpProbe.run(targetUri, options: options);
      final output = asJson
          ? ReportFormatter.formatProbeJson(report)
          : ReportFormatter.formatProbeMarkdown(report);
      return (output: output, hasFailures: report.hasFailures);
    });
  }
}
