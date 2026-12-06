import 'dart:io';

import 'package:args/command_runner.dart';

import '../firebase_config.dart';

final class FbConfigCommand extends Command<void> {
  @override
  final String name = 'fb-config';
  @override
  final String description =
      'Inject or audit Firebase Hosting caching header rules and predeploy '
      'build scripts.';

  FbConfigCommand() {
    argParser
      ..addOption(
        'file',
        abbr: 'f',
        defaultsTo: 'firebase.json',
        help: 'Path to firebase.json.',
      )
      ..addFlag(
        'add-predeploy',
        abbr: 'p',
        defaultsTo: true,
        help:
            'Add or update "flutter build web --wasm --web-content-hash" in '
            'hosting.predeploy.',
      )
      ..addFlag(
        'wasm',
        defaultsTo: true,
        help:
            'Include --wasm in the generated/updated flutter build web '
            'predeploy command.',
      )
      ..addOption(
        'site',
        help:
            'Target a specific hosting site or target name in multi-site '
            'configs.',
      )
      ..addFlag(
        'check',
        negatable: false,
        help:
            'Audit firebase.json without modifying it; exit 1 if updates '
            'are needed.',
      );
  }

  @override
  Future<void> run() async {
    final results = argResults!;
    if (results.rest.isNotEmpty) {
      usageException(
        'Unexpected positional arguments: ${results.rest.join(' ')}. '
        'Use --file (-f) to specify the path to firebase.json.',
      );
    }
    final filePath = results['file']! as String;
    final addPredeploy = results['add-predeploy']! as bool;
    final wasm = results['wasm']! as bool;
    final site = results['site'] as String?;
    final checkOnly = results['check']! as bool;

    try {
      if (checkOnly) {
        final upToDate = FirebaseConfig.check(
          filePath: filePath,
          addPredeploy: addPredeploy,
          wasm: wasm,
          site: site,
        );
        if (!upToDate) exit(1);
        return;
      }
      FirebaseConfig.configure(
        filePath: filePath,
        addPredeploy: addPredeploy,
        wasm: wasm,
        site: site,
      );
    } on FormatException catch (e) {
      stderr.writeln('Error: ${e.message}');
      exit(1);
    } catch (e) {
      stderr.writeln('Fatal error during configuration: $e');
      exit(1);
    }
  }
}
