@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:test_process/test_process.dart';

void main() {
  late HttpServer server;

  tearDown(() async {
    await server.close(force: true);
  });

  test(
    'static exits 64 when target URL is missing or timeout is invalid',
    () async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

      final missingUrl = await TestProcess.start('dart', const <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'static',
      ]);
      await expectLater(
        missingUrl.stderr,
        emitsThrough(contains('Please specify a target URL')),
      );
      await missingUrl.shouldExit(64);

      final badTimeout = await TestProcess.start('dart', <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'static',
        '--timeout',
        '0',
        'http://127.0.0.1:${server.port}',
      ]);
      await expectLater(
        badTimeout.stderr,
        emitsThrough(contains('--timeout must be a positive integer')),
      );
      await badTimeout.shouldExit(64);
    },
  );

  test('static blocks loopback by default and succeeds with '
      '--allow-private-ips --json', () async {
    server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
      ..listen((HttpRequest req) async {
        req.response.headers.set('content-type', 'text/html; charset=utf-8');
        req.response.write(
          '<!DOCTYPE html><html><body><div id="root"></div></body></html>',
        );
        await req.response.close();
      });

    final blocked = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'static',
      'http://127.0.0.1:${server.port}/',
    ]);
    await expectLater(blocked.stderr, emitsThrough(contains('SSRF blocked')));
    await blocked.shouldExit(1);

    final allowedJson = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'static',
      '--allow-private-ips',
      '--json',
      'http://127.0.0.1:${server.port}/',
    ]);
    final stdoutText = await allowedJson.stdoutStream().join('\n');
    await allowedJson.shouldExit(0);

    final parsed = jsonDecode(stdoutText) as Map<String, Object?>;
    expect(parsed, containsPair('wrapper_kind', 'js_hydrated_spa'));
    expect(parsed, containsPair('needs_tier1_wrapper_resolution', isTrue));
    expect(parsed, containsPair('summary', isA<Map<String, Object?>>()));

    final allowedMd = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'static',
      '--allow-private-ips',
      'http://127.0.0.1:${server.port}/',
    ]);
    final mdText = await allowedMd.stdoutStream().join('\n');
    await allowedMd.shouldExit(0);
    expect(mdText, contains('## App-Actionable Wins'));
    expect(mdText, contains('## Platform Rough Edges'));
  });
}
