@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_web_audit/src/http_fetcher.dart';
import 'package:test/test.dart';

void main() {
  _registerSsrfIpClassificationTests();
  _registerSsrfGuardTests();
  _registerLiveLoopbackTests();
}

void _registerSsrfIpClassificationTests() {
  group('HttpFetcher SSRF IP classification', () {
    test('blocks loopback, RFC1918, CGNAT, link-local, unspecified, ULA, and '
        'IPv4-mapped IPv6 addresses', () {
      const blocked = <String>[
        '127.0.0.1',
        '127.255.255.254',
        '0.0.0.0',
        '10.0.0.1',
        '172.16.0.1',
        '172.31.255.254',
        '192.168.1.1',
        '100.64.0.1',
        '100.127.255.254',
        '169.254.169.254',
        '198.18.0.1',
        '198.19.255.254',
        '224.0.0.1',
        '::1',
        '::',
        'fe80::1',
        'fc00::1',
        'fd12:3456::1',
        'ff02::1',
        '2002:7f00:0001::1',
        '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
        '64:ff9b:1::127.0.0.1',
        '100::1',
        '::ffff:127.0.0.1',
        '::ffff:10.0.0.5',
        '::ffff:169.254.169.254',
        '::ffff:172.16.0.1',
        '::ffff:192.168.0.1',
        '::ffff:100.64.0.1',
      ];
      for (final ip in blocked) {
        expect(
          HttpFetcher.isPrivateOrSpecialAddress(InternetAddress(ip)),
          isTrue,
          reason: '$ip must be blocked',
        );
      }
    });

    test('allows public IPv4, IPv6, and IPv4-mapped public IPv6 addresses', () {
      const allowed = <String>[
        '93.184.216.34',
        '1.1.1.1',
        '8.8.8.8',
        '172.15.255.255',
        '172.32.0.1',
        '100.63.255.255',
        '100.128.0.1',
        '2606:2800:220:1:248:1893:25c8:1946',
        '::ffff:93.184.216.34',
      ];
      for (final ip in allowed) {
        expect(
          HttpFetcher.isPrivateOrSpecialAddress(InternetAddress(ip)),
          isFalse,
          reason: '$ip should be allowed',
        );
      }
    });
  });
}

void _registerSsrfGuardTests() {
  group('HttpFetcher SSRF guards', () {
    late HttpServer server;
    var serverHits = 0;

    setUp(() async {
      serverHits = 0;
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          serverHits++;
          req.response
            ..statusCode = 200
            ..write('secret');
          await req.response.close();
        });
    });

    tearDown(() async {
      await server.close(force: true);
    });

    test(
      'blocks 127.0.0.1, ::1, ::ffff:127.0.0.1, and file:// by default',
      () async {
        final fetcher = HttpFetcher();
        addTearDown(fetcher.close);

        for (final uri in <Uri>[
          Uri.parse('http://127.0.0.1:${server.port}/'),
          Uri.parse('http://[::1]:${server.port}/'),
          Uri.parse('http://[::ffff:127.0.0.1]:${server.port}/'),
          Uri.parse('file:///etc/passwd'),
          Uri.parse('ftp://example.com/file'),
        ]) {
          await expectLater(
            fetcher.fetchDecoded(uri),
            throwsA(isA<SsrfBlockedException>()),
            reason: '$uri should throw SsrfBlockedException',
          );
        }
        expect(serverHits, 0);
      },
    );

    test('blocks hostnames whose DNS resolves to a private IP', () async {
      final fetcher = HttpFetcher(
        lookup: (String host) async => <InternetAddress>[
          InternetAddress('93.184.216.34'),
          InternetAddress('10.0.0.42'),
        ],
      );
      addTearDown(fetcher.close);

      await expectLater(
        fetcher.fetchDecoded(Uri.parse('https://dual-homed.example/')),
        throwsA(isA<SsrfBlockedException>()),
      );
    });

    test(
      're-validates every redirect hop and blocks redirect to loopback',
      () async {
        var openCount = 0;
        final fakeClient = _RedirectingFakeHttpClient(
          onOpen: (Uri uri) {
            openCount++;
            return _FakeHttpClientResponse(
              statusCode: 302,
              headers: <String, String>{
                'location': 'http://127.0.0.1:${server.port}/internal',
              },
            );
          },
        );
        final fetcher = HttpFetcher(
          client: fakeClient,
          lookup: (String host) async => <InternetAddress>[
            if (host == 'public.example')
              InternetAddress('93.184.216.34')
            else
              InternetAddress.loopbackIPv4,
          ],
        );
        addTearDown(fetcher.close);

        await expectLater(
          fetcher.fetchDecoded(Uri.parse('https://public.example/start')),
          throwsA(isA<SsrfBlockedException>()),
        );
        expect(openCount, 1);
        expect(serverHits, 0);
      },
    );
  });
}

void _registerLiveLoopbackTests() {
  group('HttpFetcher live loopback operations', () {
    late HttpServer server;

    setUp(() async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    });

    tearDown(() async {
      await server.close(force: true);
    });

    test('fetchDecoded decompresses gzip while preserving wireBytes and '
        'content-encoding header', () async {
      final plain = 'hello flutter web audit! ' * 100;
      final compressed = gzip.encode(utf8.encode(plain));

      server.listen((HttpRequest req) async {
        req.response.headers
          ..set('content-encoding', 'gzip')
          ..set('content-type', 'text/plain')
          ..set('vary', 'Accept-Encoding');
        req.response.add(compressed);
        await req.response.close();
      });

      final fetcher = HttpFetcher(allowPrivateIps: true);
      addTearDown(fetcher.close);

      final resp = await fetcher.fetchDecoded(
        Uri.parse('http://127.0.0.1:${server.port}/gzip'),
      );
      expect(resp.statusCode, 200);
      expect(resp.body, plain);
      expect(resp.wireBytes, compressed.length);
      expect(resp.wireBytes, lessThan(resp.bodyBytes.length));
      expect(resp.contentEncoding, 'gzip');
    });

    test('measureBrotliWireBytes counts chunked raw bytes without '
        'Content-Length', () async {
      final rawBrStub = Uint8List.fromList(
        List<int>.generate(4096, (i) => i & 0xff),
      );
      String? seenAcceptEncoding;

      server.listen((HttpRequest req) async {
        seenAcceptEncoding = req.headers.value('accept-encoding');
        req.response
          ..bufferOutput = false
          ..headers.chunkedTransferEncoding = true
          ..headers.set('content-encoding', 'br')
          ..add(rawBrStub.sublist(0, 1500))
          ..add(rawBrStub.sublist(1500));
        await req.response.close();
      });

      final fetcher = HttpFetcher(allowPrivateIps: true);
      addTearDown(fetcher.close);

      final measurement = await fetcher.measureBrotliWireBytes(
        Uri.parse('http://127.0.0.1:${server.port}/main.dart.wasm'),
      );
      expect(seenAcceptEncoding, 'br');
      expect(measurement.statusCode, 200);
      expect(measurement.wireBytes, 4096);
      expect(measurement.contentEncoding, 'br');
      expect(measurement.contentLengthHeader, isNull);
    });

    test(
      'enforces streaming byte cap and gzip bomb decompressed cap',
      () async {
        final bomb = gzip.encode(Uint8List(4096));
        server.listen((HttpRequest req) async {
          if (req.uri.path == '/bomb') {
            req.response.headers.set('content-encoding', 'gzip');
            req.response.add(bomb);
          } else {
            req.response.add(Uint8List(2048));
          }
          await req.response.close();
        });

        final fetcher = HttpFetcher(allowPrivateIps: true, maxBytes: 1024);
        addTearDown(fetcher.close);

        await expectLater(
          fetcher.fetchDecoded(
            Uri.parse('http://127.0.0.1:${server.port}/raw'),
          ),
          throwsA(isA<HttpFetchException>()),
        );
        await expectLater(
          fetcher.fetchDecoded(
            Uri.parse('http://127.0.0.1:${server.port}/bomb'),
          ),
          throwsA(isA<HttpFetchException>()),
        );
      },
    );

    test('enforces maxRedirects and head() returns metadata', () async {
      server.listen((HttpRequest req) async {
        if (req.uri.path == '/loop') {
          req.response
            ..statusCode = 302
            ..headers.set('location', '/loop');
        } else if (req.uri.path == '/map') {
          req.response
            ..statusCode = 200
            ..headers.set('content-type', 'application/json')
            ..headers.contentLength = 12345;
        }
        await req.response.close();
      });

      final fetcher = HttpFetcher(allowPrivateIps: true, maxRedirects: 2);
      addTearDown(fetcher.close);

      await expectLater(
        fetcher.fetchDecoded(Uri.parse('http://127.0.0.1:${server.port}/loop')),
        throwsA(isA<HttpFetchException>()),
      );

      final headResp = await fetcher.head(
        Uri.parse('http://127.0.0.1:${server.port}/map'),
      );
      expect(headResp.statusCode, 200);
      expect(headResp.contentLengthHeader, 12345);
      expect(headResp.contentType, contains('application/json'));
    });

    test('enforces total request deadline against slow-loris chunk streams, '
        'sends identity on head(), and wraps malformed redirects/network '
        'errors in HttpFetchException', () async {
      String? headAcceptEncoding;
      server.listen((HttpRequest req) async {
        if (req.uri.path == '/drip') {
          req.response.bufferOutput = false;
          for (var i = 0; i < 20; i++) {
            req.response.add(<int>[0x41]);
            await req.response.flush();
            await Future<void>.delayed(const Duration(milliseconds: 35));
          }
        } else if (req.uri.path == '/bad-redirect') {
          req.response
            ..statusCode = 302
            ..headers.set('location', 'http://[::1');
        } else if (req.uri.path == '/identity-head') {
          headAcceptEncoding = req.headers.value('accept-encoding');
          req.response
            ..statusCode = 200
            ..headers.contentLength = 4096;
        }
        await req.response.close();
      });

      final fetcher = HttpFetcher(
        allowPrivateIps: true,
        timeout: const Duration(milliseconds: 120),
      );
      addTearDown(fetcher.close);

      await expectLater(
        fetcher.fetchDecoded(Uri.parse('http://127.0.0.1:${server.port}/drip')),
        throwsA(isA<HttpFetchException>()),
      );
      await expectLater(
        fetcher.fetchDecoded(
          Uri.parse('http://127.0.0.1:${server.port}/bad-redirect'),
        ),
        throwsA(isA<HttpFetchException>()),
      );
      final headResp = await fetcher.head(
        Uri.parse('http://127.0.0.1:${server.port}/identity-head'),
      );
      expect(headAcceptEncoding, 'identity');
      expect(headResp.contentLengthHeader, 4096);
      expect(headResp.contentEncoding, isNull);

      final unusedSocket = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final closedPort = unusedSocket.port;
      await unusedSocket.close();
      await expectLater(
        fetcher.fetchDecoded(Uri.parse('http://127.0.0.1:$closedPort/')),
        throwsA(isA<HttpFetchException>()),
      );
    });

    test(
      'measureWireBytes negotiates br, gzip and fetchPrefix caps large bodies',
      () async {
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        String? capturedAccept;
        String? capturedRange;
        final gzipPayload = gzip.encode(List<int>.filled(4096, 0x41));
        final bigMap = utf8.encode(
          '{"version":3,"sources":["file:///Users/dev/app.dart"],'
          '"mappings":"${'A' * 32768}"}',
        );

        server.listen((HttpRequest req) async {
          if (req.uri.path == '/gzip-only.wasm') {
            capturedAccept = req.headers.value('accept-encoding');
            if ((capturedAccept ?? '').contains('gzip')) {
              req.response.headers
                ..set('content-type', 'application/wasm')
                ..set('content-encoding', 'gzip');
              req.response.add(gzipPayload);
            } else {
              req.response.add(List<int>.filled(4096, 0x41));
            }
          } else if (req.uri.path == '/big.map') {
            capturedRange = req.headers.value('range');
            req.response.headers.set('content-type', 'application/json');
            req.response.add(bigMap);
          }
          await req.response.close();
        });

        final fetcher = HttpFetcher(allowPrivateIps: true);
        addTearDown(fetcher.close);

        final wire = await fetcher.measureWireBytes(
          Uri.parse('http://127.0.0.1:${server.port}/gzip-only.wasm'),
        );
        expect(capturedAccept, 'br, gzip');
        expect(wire.contentEncoding, 'gzip');
        expect(wire.wireBytes, gzipPayload.length);

        final prefix = await fetcher.fetchPrefix(
          Uri.parse('http://127.0.0.1:${server.port}/big.map'),
          maxPrefixBytes: 256,
        );
        expect(capturedRange, 'bytes=0-255');
        expect(prefix.bodyBytes.length, 256);
        expect(prefix.body, contains('file:///Users/dev/app.dart'));

        await expectLater(
          fetcher.fetchPrefix(
            Uri.parse('http://127.0.0.1:${server.port}/big.map'),
            maxPrefixBytes: 0,
          ),
          throwsA(isA<RangeError>()),
        );
      },
    );

    test(
      'fetchPrefix decodes server-forced gzip responses up to maxPrefixBytes',
      () async {
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        final gzMap = gzip.encode(
          utf8.encode(
            '{"version":3,"sources":["file:///Users/dev/secret.dart"],'
            '"mappings":"${'B' * 8192}"}',
          ),
        );
        server.listen((HttpRequest req) async {
          req.response.headers
            ..set('content-type', 'application/json')
            ..set('content-encoding', 'gzip');
          req.response.add(gzMap);
          await req.response.close();
        });

        final fetcher = HttpFetcher(allowPrivateIps: true);
        addTearDown(fetcher.close);

        final prefix = await fetcher.fetchPrefix(
          Uri.parse('http://127.0.0.1:${server.port}/forced-gzip.map'),
          maxPrefixBytes: 128,
        );
        expect(prefix.bodyBytes.length, 128);
        expect(prefix.body, contains('file:///Users/dev/secret.dart'));
      },
    );
  });
}

class _RedirectingFakeHttpClient implements HttpClient {
  _RedirectingFakeHttpClient({required this.onOpen});

  final HttpClientResponse Function(Uri uri) onOpen;

  @override
  bool autoUncompress = false;

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async =>
      _FakeHttpClientRequest(url, onOpen);

  @override
  void close({bool force = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpClientRequest implements HttpClientRequest {
  _FakeHttpClientRequest(this.uri, this._onOpen);

  @override
  final Uri uri;
  final HttpClientResponse Function(Uri uri) _onOpen;

  @override
  bool followRedirects = true;

  @override
  final HttpHeaders headers = _FakeHttpHeaders(<String, String>{});

  @override
  Future<HttpClientResponse> close() async => _onOpen(uri);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpClientResponse extends Stream<List<int>>
    implements HttpClientResponse {
  _FakeHttpClientResponse({
    required this.statusCode,
    required Map<String, String> headers,
  }) : headers = _FakeHttpHeaders(headers);

  @override
  final int statusCode;

  @override
  final HttpHeaders headers;

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => const Stream<List<int>>.empty().listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FakeHttpHeaders implements HttpHeaders {
  _FakeHttpHeaders(Map<String, String> initial) : _values = Map.of(initial);

  final Map<String, String> _values;

  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {
    _values[name.toLowerCase()] = value.toString();
  }

  @override
  String? value(String name) => _values[name.toLowerCase()];

  @override
  void forEach(void Function(String name, List<String> values) action) {
    for (final entry in _values.entries) {
      action(entry.key, <String>[entry.value]);
    }
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
