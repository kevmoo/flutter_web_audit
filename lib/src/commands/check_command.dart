import 'dart:io';

import 'package:args/command_runner.dart';

import '../url_checker.dart';

class CheckCommand extends Command<void> {
  @override
  final String name = 'check';
  @override
  final String description =
      'Live HTTP audit of a deployed Flutter web application.';

  CheckCommand() {
    argParser
      ..addOption(
        'url',
        abbr: 'u',
        help: 'Target URL of the published Flutter web app.',
      )
      ..addOption(
        'platform',
        allowed: const <String>['auto', 'firebase', 'github-pages', 'generic'],
        defaultsTo: 'auto',
        help:
            'Host platform adapter mode (auto, firebase, github-pages, '
            'generic).',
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
  Future<void> run() async {
    var targetUrl = argResults!['url'] as String?;
    if (targetUrl == null && argResults!.rest.isNotEmpty) {
      targetUrl = argResults!.rest.first;
    }

    if (targetUrl == null || targetUrl.isEmpty) {
      stderr
        ..writeln(
          'Error: Please specify a target URL via --url or positional '
          'argument.',
        )
        ..writeln(usage);
      exit(64);
    }

    final verbose = globalResults?['verbose'] as bool? ?? false;
    final platformName = argResults!['platform'] as String? ?? 'auto';
    final requireWasm = argResults!['wasm'] as bool? ?? true;
    final platform = switch (platformName) {
      'firebase' => HostPlatform.firebase,
      'github-pages' => HostPlatform.githubPages,
      'generic' => HostPlatform.generic,
      _ => HostPlatform.auto,
    };
    await UrlChecker.checkUrl(
      targetUrl,
      verbose: verbose,
      platform: platform,
      requireWasm: requireWasm,
    );
  }
}
