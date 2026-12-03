import 'package:args/args.dart';
import 'package:args/command_runner.dart';

final RegExp _viewportPattern = RegExp(r'^(\d+)[xX](\d+)$');

/// Parsed viewport dimensions from `--viewport <width>x<height>`.
typedef ViewportSize = ({int width, int height});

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
ViewportSize? _parseViewportOption(String raw) {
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

/// Registers the shared Tier 1 Chrome CDP flags on [parser].
void addTier1ProbeOptions(ArgParser parser) {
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
    )
    ..addFlag(
      'allow-private-ips',
      negatable: false,
      help:
          'Allow probing loopback, private, and link-local IP addresses '
          '(disabled by default for SSRF protection).',
    )
    ..addOption(
      'timeout',
      defaultsTo: '25',
      help: 'Readiness and probe timeout in seconds.',
    );
}

/// Resolves and validates the target URL for [command], throwing a
/// [UsageException] (exit code 64) when missing or malformed.
Uri resolveTargetUriOrThrow(Command<void> command) {
  final rawUrl = _extractTargetUrlArg(command.argResults!);
  if (rawUrl == null) {
    command.usageException(
      'Please specify a target URL via --url or positional argument.',
    );
  }
  final parsed = _parseHttpLikeUri(rawUrl);
  if (parsed == null) {
    command.usageException('Invalid target URL: "$rawUrl"');
  }
  return parsed;
}

/// Parses `--viewport` for [command], throwing a [UsageException] on invalid
/// syntax or non-positive dimensions.
ViewportSize parseViewportOrThrow(Command<void> command) {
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
