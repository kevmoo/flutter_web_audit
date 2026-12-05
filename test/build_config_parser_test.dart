@TestOn('vm')
library;

import 'package:flutter_web_audit/src/build_config_parser.dart';
import 'package:test/test.dart';

void main() {
  group('BuildConfigParser', () {
    test('extracts direct *.dart.js entrypoint and canvasKitBaseUrl when '
        'flutter_bootstrap.js is absent', () {
      const indexHtml = '''
<!DOCTYPE html>
<html>
<head>
  <script>
    window.flutterConfiguration = { canvasKitBaseUrl: "/canvaskit/" };
  </script>
</head>
<body>
  <script defer src="main.foss.dart.js?v=5.14.1"></script>
</body>
</html>
''';
      final parsed = BuildConfigParser.parse(
        bootstrapBody: '',
        indexHtml: indexHtml,
      );

      expect(parsed.mainJsPath, 'main.foss.dart.js?v=5.14.1');
      expect(parsed.mainWasmPath, isNull);
      expect(parsed.summary.hasDart2Js, isTrue);
      expect(parsed.summary.hasDart2Wasm, isFalse);
      expect(parsed.summary.compileTargets, <String>['dart2js']);
      expect(parsed.summary.canvasKitBaseUrl, '/canvaskit/');
      expect(parsed.summary.usesGstaticCanvasKitCdn, isFalse);
    });

    test('preserves _flutter.buildConfig precedence and skips direct fallback '
        'when index.html references flutter_bootstrap.js', () {
      const htmlWithBootstrap = '''
<!DOCTYPE html>
<html>
<body>
  <script src="flutter_bootstrap.js" async></script>
  <script src="main.foss.dart.js?v=5.14.1"></script>
</body>
</html>
''';
      final missingBootstrap = BuildConfigParser.parse(
        bootstrapBody: '',
        indexHtml: htmlWithBootstrap,
      );
      expect(missingBootstrap.mainJsPath, isNull);
      expect(missingBootstrap.summary.hasDart2Js, isFalse);
      expect(missingBootstrap.summary.compileTargets, isEmpty);

      const wasmOnlyBootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm"
    }
  ]
};
''';
      final parsedWasmOnly = BuildConfigParser.parse(
        bootstrapBody: wasmOnlyBootstrap,
        indexHtml: '<script src="main.foss.dart.js?v=5.14.1"></script>',
      );
      expect(parsedWasmOnly.mainWasmPath, 'main.dart.wasm');
      expect(parsedWasmOnly.mainJsPath, isNull);
      expect(parsedWasmOnly.summary.hasDart2Wasm, isTrue);
      expect(parsedWasmOnly.summary.hasDart2Js, isFalse);
    });

    test('normalizes same-origin absolute direct script and rejects '
        'cross-origin or protocol-relative scripts', () {
      final baseUri = Uri.parse('https://app.20261205.example.com/');

      const url = 'https://app.20261205.example.com/main.foss.dart.js?v=5.14.1';
      final sameOrigin = BuildConfigParser.parse(
        bootstrapBody: '',
        indexHtml: '<script src="$url"></script>',
        baseUri: baseUri,
      );
      expect(sameOrigin.mainJsPath, '/main.foss.dart.js?v=5.14.1');
      expect(sameOrigin.summary.hasDart2Js, isTrue);

      final crossOrigin = BuildConfigParser.parse(
        bootstrapBody: '',
        indexHtml: '<script src="//evil.com/main.dart.js?v=1"></script>',
        baseUri: baseUri,
      );
      expect(crossOrigin.mainJsPath, isNull);
      expect(crossOrigin.summary.hasDart2Js, isFalse);
    });
  });
}
