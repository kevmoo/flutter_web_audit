import 'dart:io';

import 'package:args/command_runner.dart';
import 'package:flutter_web_audit/src/commands/audit_command.dart';
import 'package:flutter_web_audit/src/commands/check_command.dart';
import 'package:flutter_web_audit/src/commands/fb_config_command.dart';
import 'package:flutter_web_audit/src/commands/probe_command.dart';
import 'package:flutter_web_audit/src/commands/static_command.dart';
import 'package:stack_trace/stack_trace.dart';

void main(List<String> args) {
  Chain.capture(
    () async {
      final runner =
          CommandRunner<void>(
              'flutter_web_audit',
              'CLI tool to audit and configure caching headers for Flutter '
                  'web apps.',
            )
            ..addCommand(FbConfigCommand())
            ..addCommand(CheckCommand())
            ..addCommand(StaticCommand())
            ..addCommand(ProbeCommand())
            ..addCommand(AuditCommand());

      runner.argParser.addFlag(
        'verbose',
        abbr: 'v',
        negatable: false,
        help: 'Show additional command output.',
      );

      await runner.run(args);
    },
    onError: (Object error, Chain chain) {
      if (error is UsageException) {
        stderr
          ..writeln(error.message)
          ..writeln(error.usage);
        exit(64);
      } else {
        stderr
          ..writeln('Fatal error: $error')
          ..writeln(chain.terse);
        exit(1);
      }
    },
  );
}
