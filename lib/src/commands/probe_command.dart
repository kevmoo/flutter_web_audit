import 'dart:io';

import 'package:args/command_runner.dart';

import '../cdp_probe.dart';
import '../chrome_cdp.dart';
import '../http_fetcher.dart';
import '../report_formatter.dart';
import 'cli_args.dart';

/// Tier 1 headless Chrome CDP runtime, boot-timing, and accessibility probe.
class ProbeCommand extends Command<void> {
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
    final results = argResults!;
    final targetUri = resolveTargetUriOrThrow(this);
    final viewport = parseViewportOrThrow(this);
    final timeoutSeconds = parseTimeoutSecondsOrThrow(this);
    final asJson = results['json']! as bool;

    final options = CdpProbeOptions(
      width: viewport.width,
      height: viewport.height,
      warm: results['warm']! as bool,
      a11yFocus: results['a11y-focus']! as bool,
      allowPrivateIps: results['allow-private-ips']! as bool,
      chromeBinary: results['chrome-binary'] as String?,
      timeout: Duration(seconds: timeoutSeconds),
    );

    try {
      final report = await CdpProbe.run(targetUri, options: options);
      final output = asJson
          ? ReportFormatter.formatProbeJson(report)
          : ReportFormatter.formatProbeMarkdown(report);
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
    }
  }
}
