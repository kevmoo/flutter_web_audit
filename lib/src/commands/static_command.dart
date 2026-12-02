import 'dart:io';

import 'package:args/command_runner.dart';

import '../http_fetcher.dart';
import '../report_formatter.dart';
import '../static_auditor.dart';

/// Tier 0 static HTTP, caching, Wasm binary, and manifest audit command.
class StaticCommand extends Command<void> {
  @override
  String get name => 'static';

  @override
  String get description =>
      'Tier 0 static HTTP, Wasm binary, and manifest audit (no browser).';

  StaticCommand() {
    argParser
      ..addOption(
        'url',
        abbr: 'u',
        help: 'Target URL of the deployed Flutter web application.',
      )
      ..addFlag(
        'json',
        negatable: false,
        help: 'Emit a compact machine-readable JSON report.',
      )
      ..addFlag(
        'content-hash',
        help:
            'Enforce strict --web-content-hash checks even if unhashed '
            'entrypoints are served.',
      )
      ..addFlag(
        'allow-private-ips',
        negatable: false,
        help:
            'Allow auditing loopback, private, and link-local IP addresses '
            '(disabled by default for SSRF protection).',
      )
      ..addFlag(
        'wasm',
        defaultsTo: true,
        help:
            'Require a WebAssembly (dart2wasm) build target in '
            'flutter_bootstrap.js.',
      )
      ..addOption(
        'timeout',
        defaultsTo: '15',
        help: 'Per-request HTTP timeout in seconds.',
      );
  }

  @override
  Future<void> run() async {
    final targetUrl = _resolveTargetUrl();
    final parsedUri = Uri.tryParse(targetUrl);
    if (parsedUri == null || !parsedUri.hasScheme || parsedUri.host.isEmpty) {
      stderr
        ..writeln('Error: Invalid target URL: "$targetUrl"')
        ..writeln(usage);
      exit(64);
    }
    final timeoutSeconds = _parseTimeoutSeconds();
    final asJson = argResults!['json']! as bool;
    final strictContentHash = argResults!['content-hash']! as bool;
    final allowPrivateIps = argResults!['allow-private-ips']! as bool;
    final requireWasm = argResults!['wasm']! as bool;

    final auditor = StaticAuditor(
      requireWasm: requireWasm,
      strictContentHash: strictContentHash,
      allowPrivateIps: allowPrivateIps,
      timeout: Duration(seconds: timeoutSeconds),
    );
    try {
      final report = await auditor.audit(targetUrl);
      final output = asJson
          ? ReportFormatter.formatJson(report)
          : ReportFormatter.formatMarkdown(report);
      stdout.writeln(output);
      if (report.hasFailures) {
        exitCode = 1;
      }
    } on SsrfBlockedException catch (e) {
      stderr.writeln('Error: $e');
      exit(1);
    } on HttpFetchException catch (e) {
      stderr.writeln('Error: $e');
      exit(1);
    } finally {
      auditor.close();
    }
  }

  String _resolveTargetUrl() {
    var targetUrl = argResults!['url'] as String?;
    if (targetUrl == null && argResults!.rest.isNotEmpty) {
      targetUrl = argResults!.rest.first;
    }
    if (targetUrl == null || targetUrl.trim().isEmpty) {
      stderr
        ..writeln(
          'Error: Please specify a target URL via --url or positional '
          'argument.',
        )
        ..writeln(usage);
      exit(64);
    }
    return targetUrl.trim();
  }

  int _parseTimeoutSeconds() {
    final raw = argResults!['timeout']! as String;
    final seconds = int.tryParse(raw);
    if (seconds == null || seconds <= 0) {
      stderr
        ..writeln('Error: --timeout must be a positive integer (got "$raw").')
        ..writeln(usage);
      exit(64);
    }
    return seconds;
  }
}
