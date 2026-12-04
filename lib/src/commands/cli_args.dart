import 'dart:io';

import 'package:args/args.dart';
import 'package:args/command_runner.dart';

import '../cdp_probe.dart';
import '../chrome_cdp.dart';
import '../http_fetcher.dart';
import '../static_auditor.dart';

final RegExp _viewportPattern = RegExp(r'^(\d+)[xX](\d+)$');

/// Parsed viewport dimensions from `--viewport <width>x<height>`.
typedef _ViewportSize = ({int width, int height});

/// Resolves the target URL string from `--url` or the first positional arg.
String? _extractTargetUrlArg(ArgResults results) {
  final optionUrl = results['url'] as String?;
  final raw = (optionUrl != null && optionUrl.trim().isNotEmpty)
      ? optionUrl
      : (results.rest.isNotEmpty ? results.rest.first : null);
  final trimmed = raw?.trim();
  if (trimmed == null || trimmed.isEmpty) return null;
  return trimmed;
}

/// Parses and validates an absolute URL with a scheme and non-empty host.
Uri? _parseHttpLikeUri(String rawUrl) {
  final uri = Uri.tryParse(rawUrl);
  if (uri == null || !uri.hasScheme || uri.host.isEmpty) return null;
  return uri;
}

/// Parses `--viewport <width>x<height>` into positive pixel dimensions.
_ViewportSize? _parseViewportOption(String raw) {
  final match = _viewportPattern.firstMatch(raw.trim());
  if (match == null) return null;
  final width = int.tryParse(match.group(1)!);
  final height = int.tryParse(match.group(2)!);
  if (width == null || height == null || width <= 0 || height <= 0) {
    return null;
  }
  return (width: width, height: height);
}

/// Parses a positive integer CLI option (such as `--timeout`).
int? _parsePositiveIntOption(String raw) {
  final value = int.tryParse(raw.trim());
  if (value == null || value <= 0) return null;
  return value;
}

/// Registers common audit CLI flags (`--url`, `--json`,
/// `--allow-private-ips`, `--timeout`) on [parser].
void addCommonAuditOptions(
  ArgParser parser, {
  required String defaultTimeout,
  required String timeoutHelp,
  required String allowPrivateIpsHelp,
}) {
  parser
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
    ..addFlag('allow-private-ips', negatable: false, help: allowPrivateIpsHelp)
    ..addOption('timeout', defaultsTo: defaultTimeout, help: timeoutHelp);
}

/// Registers the shared Tier 1 Chrome CDP flags on [parser].
void addTier1ProbeOptions(ArgParser parser) {
  addCommonAuditOptions(
    parser,
    defaultTimeout: '25',
    timeoutHelp: 'Readiness and probe timeout in seconds.',
    allowPrivateIpsHelp:
        'Allow probing loopback, private, and link-local IP addresses '
        '(disabled by default for SSRF protection).',
  );
  parser
    ..addFlag(
      'warm',
      negatable: false,
      help:
          'Run a 2-launch cold + warm disk-cache comparison using a shared '
          'temp --user-data-dir.',
    )
    ..addFlag(
      'a11y-focus',
      negatable: false,
      help:
          'Sample up to 12 focusable controls for WCAG 1.4.11 canvas '
          'focus-ring contrast.',
    )
    ..addOption(
      'viewport',
      defaultsTo: '1440x900',
      help: 'Browser viewport dimensions as <width>x<height>.',
    )
    ..addOption(
      'chrome-binary',
      help: 'Explicit path to a Chrome or Chromium executable.',
    );
}

/// Registers the shared Tier 0 static audit flags (`--content-hash`, `--wasm`).
void addStaticAuditFlags(ArgParser parser) {
  parser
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

/// Resolves the non-empty raw target URL string for [command], throwing a
/// [UsageException] (exit code 64) when omitted.
String resolveTargetUrlOrThrow(Command<void> command) {
  final rawUrl = _extractTargetUrlArg(command.argResults!);
  if (rawUrl == null) {
    command.usageException(
      'Please specify a target URL via --url or positional argument.',
    );
  }
  return rawUrl;
}

/// Resolves and validates the target URL for [command], throwing a
/// [UsageException] (exit code 64) when missing or malformed.
Uri resolveTargetUriOrThrow(Command<void> command) {
  final rawUrl = resolveTargetUrlOrThrow(command);
  final parsed = _parseHttpLikeUri(rawUrl);
  if (parsed == null) {
    command.usageException('Invalid target URL: "$rawUrl"');
  }
  return parsed;
}

_ViewportSize _parseViewportOrThrow(Command<void> command) {
  final raw = command.argResults!['viewport']! as String;
  final viewport = _parseViewportOption(raw);
  if (viewport == null) {
    command.usageException(
      '--viewport must be formatted as <width>x<height> with positive '
      'integers (got "$raw").',
    );
  }
  return viewport;
}

/// Parses `--timeout` for [command], throwing a [UsageException] on invalid or
/// non-positive integers.
int parseTimeoutSecondsOrThrow(Command<void> command) {
  final raw = command.argResults!['timeout']! as String;
  final seconds = _parsePositiveIntOption(raw);
  if (seconds == null) {
    command.usageException(
      '--timeout must be a positive integer (got "$raw").',
    );
  }
  return seconds;
}

/// Parses Tier 1 Chrome CDP probe options registered by [addTier1ProbeOptions].
CdpProbeOptions parseCdpProbeOptions(Command<void> command) {
  final results = command.argResults!;
  final viewport = _parseViewportOrThrow(command);
  final timeoutSeconds = parseTimeoutSecondsOrThrow(command);
  return CdpProbeOptions(
    width: viewport.width,
    height: viewport.height,
    warm: results['warm']! as bool,
    a11yFocus: results['a11y-focus']! as bool,
    allowPrivateIps: results['allow-private-ips']! as bool,
    chromeBinary: results['chrome-binary'] as String?,
    timeout: Duration(seconds: timeoutSeconds),
  );
}

/// Builds a [StaticAuditor] from parsed static-audit CLI flags in [results].
StaticAuditor buildStaticAuditor(
  ArgResults results, {
  required Duration timeout,
}) => StaticAuditor(
  requireWasm: results['wasm']! as bool,
  strictContentHash: results['content-hash']! as bool,
  allowPrivateIps: results['allow-private-ips']! as bool,
  timeout: timeout,
);

/// Runs a CLI audit/probe [action], writing its formatted output to `stdout`,
/// setting `exitCode = 1` on audit failures, and reporting expected network,
/// SSRF, and Chrome launch exceptions to `stderr`.
Future<void> runAuditCommand(
  Future<({String output, bool hasFailures})> Function() action,
) async {
  try {
    final result = await action();
    stdout.writeln(result.output);
    if (result.hasFailures) {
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
