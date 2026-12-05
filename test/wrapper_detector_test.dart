@TestOn('vm')
library;

import 'package:flutter_web_audit/src/wrapper_detector.dart';
import 'package:test/test.dart';

void main() {
  group('WrapperDetector', () {
    test('classifies standard flutter_bootstrap.js HTML as standalone', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <script src="flutter_bootstrap.js" async></script>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.standalone);
      expect(result.needsTier1WrapperResolution, isFalse);
      expect(result.hasFlutterBootstrap, isTrue);
      expect(result.hasRocketLoader, isFalse);
      expect(result.iframes, isEmpty);
    });

    test('detects marketing wrapper inert and eager iframes while ignoring '
        'analytics iframes', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <iframe src="https://www.googletagmanager.com/ns.html?id=GTM-123"></iframe>
  <iframe src="https://app.example.com/demo/" inert loading="eager"></iframe>
  <iframe src="https://app.example.com/preview/" loading="lazy"></iframe>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.iframeEmbed);
      expect(result.needsTier1WrapperResolution, isTrue);
      expect(result.iframes, hasLength(2));
      expect(result.iframes[0].src, 'https://app.example.com/demo/');
      expect(result.iframes[0].isInert, isTrue);
      expect(result.iframes[0].isEager, isTrue);
      expect(result.iframes[1].isInert, isFalse);
      expect(result.iframes[1].isEager, isFalse);
    });

    test('detects Cloudflare Rocket Loader on standalone Flutter page', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <script type="a1b2c3d4e5f60718293a4b5c-text/javascript" src="flutter_bootstrap.js"></script>
  <script src="/cdn-cgi/scripts/7d0fa10a/cloudflare-static/rocket-loader.min.js" defer></script>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.rocketLoader);
      expect(result.needsTier1WrapperResolution, isFalse);
      expect(result.hasRocketLoader, isTrue);
      expect(result.rocketLoaderRewrittenScripts, 1);
    });

    test('detects JS-hydrated SPA shells without Flutter markers', () {
      const nextHtml = '''
<!DOCTYPE html>
<html>
<body>
  <div id="__next"></div>
  <script id="__NEXT_DATA__" type="application/json">{}</script>
</body>
</html>
''';
      final result = WrapperDetector.detect(nextHtml);
      expect(result.kind, WrapperKind.jsHydratedSpa);
      expect(result.needsTier1WrapperResolution, isTrue);
      expect(result.spaShellHint, 'Next.js');
    });

    test('classifies unrecognized non-Flutter HTML as unknown requiring '
        'Tier 1 resolution and ignores HTML comments', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <!-- <script src="flutter_bootstrap.js"></script> -->
  <!-- <iframe src="https://app.example/commented" inert></iframe> -->
  <h1>Hello</h1>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.unknown);
      expect(result.needsTier1WrapperResolution, isTrue);
      expect(result.hasFlutterBootstrap, isFalse);
      expect(result.iframes, isEmpty);
    });

    test('detects custom-named direct *.dart.js script tags as standalone', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <script src="https://demo.example/js/pdf.min.js"></script>
  <script defer src="main.foss.dart.js?v=5.14.1" type="application/javascript"></script>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.standalone);
      expect(result.needsTier1WrapperResolution, isFalse);
      expect(result.hasFlutterBootstrap, isFalse);
      expect(result.hasFlutterJs, isTrue);
      expect(result.directDartJsPath, 'main.foss.dart.js?v=5.14.1');
      expect(result.directLegacyDartJsPath, 'main.foss.dart.js?v=5.14.1');

      const hashedHtml = '''
<!DOCTYPE html>
<html>
<body>
  <script src="./sub/app.dart.5f77f974.js?v=2#boot"></script>
</body>
</html>
''';
      final hashed = WrapperDetector.detect(hashedHtml);
      expect(hashed.kind, WrapperKind.standalone);
      expect(hashed.hasFlutterJs, isTrue);
      expect(hashed.directDartJsPath, 'sub/app.dart.5f77f974.js?v=2');
      expect(hashed.directLegacyDartJsPath, 'sub/app.dart.5f77f974.js?v=2');

      const bootstrapAndCustom = '''
<!DOCTYPE html>
<html>
<body>
  <script src="flutter_bootstrap.js" async></script>
  <script src="main.foss.dart.js?v=5.14.1"></script>
</body>
</html>
''';
      final withBootstrap = WrapperDetector.detect(bootstrapAndCustom);
      expect(withBootstrap.hasFlutterBootstrap, isTrue);
      expect(withBootstrap.directLegacyDartJsPath, isNull);
    });

    test('detects window.flutterConfiguration and flutter_service_worker.js as '
        'standalone', () {
      const configHtml = '''
<!DOCTYPE html>
<html>
<head>
  <script>
    window.flutterConfiguration = { canvasKitBaseUrl: "/canvaskit/" };
  </script>
</head>
<body></body>
</html>
''';
      final configResult = WrapperDetector.detect(configHtml);
      expect(configResult.kind, WrapperKind.standalone);
      expect(configResult.needsTier1WrapperResolution, isFalse);
      expect(configResult.hasFlutterJs, isTrue);
      expect(configResult.directDartJsPath, isNull);

      const swHtml = '''
<!DOCTYPE html>
<html>
<body>
  <script>
    navigator.serviceWorker.register('flutter_service_worker.js?v=5.14.1');
  </script>
</body>
</html>
''';
      final swResult = WrapperDetector.detect(swHtml);
      expect(swResult.kind, WrapperKind.standalone);
      expect(swResult.needsTier1WrapperResolution, isFalse);
      expect(swResult.hasFlutterJs, isTrue);
      expect(swResult.directDartJsPath, isNull);
    });

    test('ignores non-Dart scripts, data-src, unsafe schemes, and commented '
        'custom loaders', () {
      const html = '''
<!DOCTYPE html>
<html>
<body>
  <!-- <script src="main.foss.dart.js?v=5.14.1"></script> -->
  <!-- window.flutterConfiguration = {}; -->
  <!-- navigator.serviceWorker.register('flutter_service_worker.js'); -->
  <script src="js/pdf.min.js"></script>
  <script src="dart.js"></script>
  <script src="main.foss.dart.js.map"></script>
  <script data-src="main.foss.dart.js"></script>
  <script src="javascript:main.foss.dart.js"></script>
</body>
</html>
''';
      final result = WrapperDetector.detect(html);
      expect(result.kind, WrapperKind.unknown);
      expect(result.needsTier1WrapperResolution, isTrue);
      expect(result.hasFlutterJs, isFalse);
      expect(result.directDartJsPath, isNull);
    });
  });
}
