import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

/// Thrown when an outbound request violates SSRF host/scheme restrictions.
class SsrfBlockedException implements Exception {
  const SsrfBlockedException(this.uri, this.reason);

  final Uri uri;
  final String reason;

  @override
  String toString() => 'SSRF blocked for $uri: $reason';
}

/// Thrown when an HTTP fetch fails due to timeout, byte cap, or redirect limit.
class HttpFetchException implements Exception {
  const HttpFetchException(this.uri, this.message);

  final Uri uri;
  final String message;

  @override
  String toString() => 'HTTP fetch failed for $uri: $message';
}

/// Decoded HTTP response with original wire metadata preserved.
class FetchedResponse {
  const FetchedResponse({
    required this.requestedUri,
    required this.finalUri,
    required this.statusCode,
    required this.headers,
    required this.bodyBytes,
    required this.wireBytes,
    this.contentEncoding,
    this.contentLengthHeader,
    this.redirectCount = 0,
  });

  final Uri requestedUri;
  final Uri finalUri;
  final int statusCode;
  final Map<String, String> headers;
  final Uint8List bodyBytes;
  final int wireBytes;
  final String? contentEncoding;
  final int? contentLengthHeader;
  final int redirectCount;

  String get body => utf8.decode(bodyBytes, allowMalformed: true);
}

/// Raw wire size measured by streaming a `Accept-Encoding: br` response.
class WireSizeMeasurement {
  const WireSizeMeasurement({
    required this.statusCode,
    required this.finalUri,
    required this.wireBytes,
    this.contentEncoding,
    this.contentLengthHeader,
  });

  final int statusCode;
  final Uri finalUri;
  final int wireBytes;
  final String? contentEncoding;
  final int? contentLengthHeader;
}

/// Metadata returned by a `HEAD` request.
class HeadResponse {
  const HeadResponse({
    required this.statusCode,
    required this.finalUri,
    required this.headers,
    this.contentLengthHeader,
    this.contentType,
  });

  final int statusCode;
  final Uri finalUri;
  final Map<String, String> headers;
  final int? contentLengthHeader;
  final String? contentType;
}

typedef DnsLookup = Future<List<InternetAddress>> Function(String host);

/// Safe `dart:io` HTTP fetcher with SSRF guards, manual redirect validation,
/// per-request timeouts, streaming byte caps, and Brotli wire measurement.
class HttpFetcher {
  HttpFetcher({
    this.allowPrivateIps = false,
    this.timeout = const Duration(seconds: 15),
    this.maxBytes = 50 * 1024 * 1024,
    this.maxRedirects = 5,
    DnsLookup? lookup,
    HttpClient? client,
  }) : _lookup = lookup ?? InternetAddress.lookup,
       _client = client ?? (HttpClient()..autoUncompress = false),
       _ownsClient = client == null {
    _client.autoUncompress = false;
  }

  final bool allowPrivateIps;
  final Duration timeout;
  final int maxBytes;
  final int maxRedirects;
  final DnsLookup _lookup;
  final HttpClient _client;
  final bool _ownsClient;

  static const Set<int> _redirectStatuses = <int>{301, 302, 303, 307, 308};

  void close() {
    if (_ownsClient) {
      _client.close(force: true);
    }
  }

  /// Fetches [uri] with `Accept-Encoding: gzip`, returning decoded bytes and
  /// wire metadata.
  Future<FetchedResponse> fetchDecoded(
    Uri uri, {
    Map<String, String> headers = const <String, String>{},
  }) async {
    final requestHeaders = <String, String>{
      'accept-encoding': 'gzip',
      ...headers,
    };
    final result = await _sendWithRedirects(
      method: 'GET',
      uri: uri,
      headers: requestHeaders,
    );
    final wireBytes = await _readCappedBytes(result.response, result.finalUri);
    final respHeaders = _flattenHeaders(result.response.headers);
    final encoding = respHeaders['content-encoding']?.toLowerCase();
    final decodedBytes = _decodeBody(wireBytes, encoding, result.finalUri);

    return FetchedResponse(
      requestedUri: uri,
      finalUri: result.finalUri,
      statusCode: result.response.statusCode,
      headers: respHeaders,
      bodyBytes: decodedBytes,
      wireBytes: wireBytes.length,
      contentEncoding: respHeaders['content-encoding'],
      contentLengthHeader: int.tryParse(respHeaders['content-length'] ?? ''),
      redirectCount: result.redirectCount,
    );
  }

  /// Streams [uri] with `Accept-Encoding: br` and counts wire bytes without
  /// buffering or decoding the Brotli payload.
  Future<WireSizeMeasurement> measureBrotliWireBytes(Uri uri) async {
    final result = await _sendWithRedirects(
      method: 'GET',
      uri: uri,
      headers: const <String, String>{'accept-encoding': 'br'},
    );
    final wireBytes = await _countCappedBytes(result.response, result.finalUri);
    final respHeaders = _flattenHeaders(result.response.headers);

    return WireSizeMeasurement(
      statusCode: result.response.statusCode,
      finalUri: result.finalUri,
      wireBytes: wireBytes,
      contentEncoding: respHeaders['content-encoding'],
      contentLengthHeader: int.tryParse(respHeaders['content-length'] ?? ''),
    );
  }

  /// Issues a `HEAD` request to [uri] with full SSRF and redirect validation.
  Future<HeadResponse> head(Uri uri) async {
    final result = await _sendWithRedirects(
      method: 'HEAD',
      uri: uri,
      headers: const <String, String>{},
    );
    await result.response.drain<void>().timeout(timeout);
    final respHeaders = _flattenHeaders(result.response.headers);

    return HeadResponse(
      statusCode: result.response.statusCode,
      finalUri: result.finalUri,
      headers: respHeaders,
      contentLengthHeader: int.tryParse(respHeaders['content-length'] ?? ''),
      contentType: respHeaders['content-type'],
    );
  }

  /// Returns an `http.Client` backed by this fetcher, optionally sharing
  /// [cache] for unconditional `GET` responses.
  http.Client asHttpClient({Map<Uri, FetchedResponse>? cache}) =>
      FetcherHttpClient(this, cache: cache);

  Future<({HttpClientResponse response, Uri finalUri, int redirectCount})>
  _sendWithRedirects({
    required String method,
    required Uri uri,
    required Map<String, String> headers,
  }) async {
    var currentUri = uri;
    var currentMethod = method;

    for (var hop = 0; hop <= maxRedirects; hop++) {
      await validateUri(currentUri);
      final response = await _openSingleRequest(
        method: currentMethod,
        uri: currentUri,
        headers: headers,
      );

      final location = response.headers.value(HttpHeaders.locationHeader);
      if (!_redirectStatuses.contains(response.statusCode) ||
          location == null) {
        return (response: response, finalUri: currentUri, redirectCount: hop);
      }

      await response.drain<void>().timeout(timeout);
      if (hop == maxRedirects) {
        throw HttpFetchException(uri, 'Too many redirects (>$maxRedirects).');
      }
      currentUri = currentUri.resolve(location);
      if (response.statusCode == 303 && currentMethod != 'HEAD') {
        currentMethod = 'GET';
      }
    }

    throw HttpFetchException(uri, 'Too many redirects (>$maxRedirects).');
  }

  Future<HttpClientResponse> _openSingleRequest({
    required String method,
    required Uri uri,
    required Map<String, String> headers,
  }) async {
    try {
      final request = await _client.openUrl(method, uri).timeout(timeout);
      request.followRedirects = false;
      for (final entry in headers.entries) {
        request.headers.set(entry.key, entry.value);
      }
      return await request.close().timeout(timeout);
    } on TimeoutException {
      throw HttpFetchException(
        uri,
        'Request timed out after ${timeout.inSeconds}s.',
      );
    }
  }

  /// Validates [uri] scheme and resolved IP addresses against SSRF rules.
  Future<void> validateUri(Uri uri) async {
    final scheme = uri.scheme.toLowerCase();
    if (scheme != 'http' && scheme != 'https') {
      throw SsrfBlockedException(
        uri,
        'Only http and https schemes are allowed (got "$scheme").',
      );
    }
    if (uri.host.isEmpty) {
      throw SsrfBlockedException(uri, 'Missing host.');
    }
    if (allowPrivateIps) return;

    final addresses = await _resolveHost(uri);
    for (final addr in addresses) {
      if (isPrivateOrSpecialAddress(addr)) {
        throw SsrfBlockedException(
          uri,
          'Host "${uri.host}" resolves to blocked address ${addr.address}.',
        );
      }
    }
  }

  Future<List<InternetAddress>> _resolveHost(Uri uri) async {
    final literal = InternetAddress.tryParse(uri.host);
    if (literal != null) return <InternetAddress>[literal];

    try {
      final resolved = await _lookup(uri.host).timeout(timeout);
      if (resolved.isEmpty) {
        throw HttpFetchException(uri, 'DNS lookup returned no addresses.');
      }
      return resolved;
    } on TimeoutException {
      throw HttpFetchException(
        uri,
        'DNS lookup timed out after ${timeout.inSeconds}s.',
      );
    } on SocketException catch (e) {
      throw HttpFetchException(uri, 'DNS lookup failed: ${e.message}');
    }
  }

  Future<Uint8List> _readCappedBytes(
    HttpClientResponse response,
    Uri uri,
  ) async {
    final builder = BytesBuilder(copy: false);
    var total = 0;
    try {
      await for (final chunk in response.timeout(timeout)) {
        total += chunk.length;
        if (total > maxBytes) {
          throw HttpFetchException(
            uri,
            'Response exceeded max byte cap ($maxBytes bytes).',
          );
        }
        builder.add(chunk);
      }
    } on TimeoutException {
      throw HttpFetchException(
        uri,
        'Response stream timed out after ${timeout.inSeconds}s.',
      );
    }
    return builder.takeBytes();
  }

  Future<int> _countCappedBytes(HttpClientResponse response, Uri uri) async {
    var total = 0;
    try {
      await for (final chunk in response.timeout(timeout)) {
        total += chunk.length;
        if (total > maxBytes) {
          throw HttpFetchException(
            uri,
            'Response exceeded max byte cap ($maxBytes bytes).',
          );
        }
      }
    } on TimeoutException {
      throw HttpFetchException(
        uri,
        'Response stream timed out after ${timeout.inSeconds}s.',
      );
    }
    return total;
  }

  Uint8List _decodeBody(Uint8List wireBytes, String? encoding, Uri uri) {
    if (encoding == null || !_isGzipEncoding(encoding)) {
      return wireBytes;
    }
    if (wireBytes.isEmpty) return Uint8List(0);
    final sink = _CappedBytesSink(maxBytes, uri);
    try {
      gzip.decoder.startChunkedConversion(sink)
        ..add(wireBytes)
        ..close();
    } on FormatException catch (e) {
      throw HttpFetchException(uri, 'Failed to decompress gzip: ${e.message}');
    }
    return sink.takeBytes();
  }

  static bool _isGzipEncoding(String encoding) =>
      encoding.split(',').map((String s) => s.trim()).contains('gzip');

  static Map<String, String> _flattenHeaders(HttpHeaders headers) {
    final map = <String, String>{};
    headers.forEach((String name, List<String> values) {
      map[name.toLowerCase()] = values.join(', ');
    });
    return map;
  }

  /// Returns `true` if [address] is loopback, private, link-local, CGNAT,
  /// ULA, unspecified, multicast, or an IPv4-mapped IPv6 equivalent.
  static bool isPrivateOrSpecialAddress(InternetAddress address) {
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4 && bytes.length == 4) {
      return _isPrivateIpv4Bytes(bytes, 0);
    }
    if (address.type == InternetAddressType.IPv6 && bytes.length == 16) {
      return _isPrivateIpv6Bytes(bytes);
    }
    return true;
  }

  static bool _isPrivateIpv4Bytes(Uint8List b, int o) {
    final b0 = b[o];
    final b1 = b[o + 1];
    if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return true;
    if (b0 == 169 && b1 == 254) return true;
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
    if (b0 == 192 && b1 == 168) return true;
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;
    return false;
  }

  static bool _isPrivateIpv6Bytes(Uint8List b) {
    if (_isAllZero(b, 0, 15)) {
      return b[15] == 0 || b[15] == 1;
    }
    if (_isIpv4MappedIpv6(b) || _isNat64Ipv6(b)) {
      return _isPrivateIpv4Bytes(b, 12);
    }
    if (_isAllZero(b, 0, 12)) {
      return _isPrivateIpv4Bytes(b, 12);
    }
    final b0 = b[0];
    final b1 = b[1];
    if ((b0 & 0xfe) == 0xfc) return true; // fc00::/7 ULA
    if (b0 == 0xfe && (b1 & 0xc0) == 0x80) return true; // fe80::/10 link-local
    if (b0 == 0xfe && (b1 & 0xc0) == 0xc0) return true; // fec0::/10 site-local
    if (b0 == 0xff) return true; // ff00::/8 multicast
    return false;
  }

  static bool _isIpv4MappedIpv6(Uint8List b) =>
      _isAllZero(b, 0, 10) && b[10] == 0xff && b[11] == 0xff;

  static bool _isNat64Ipv6(Uint8List b) =>
      b[0] == 0x00 &&
      b[1] == 0x64 &&
      b[2] == 0xff &&
      b[3] == 0x9b &&
      _isAllZero(b, 4, 12);

  static bool _isAllZero(Uint8List b, int start, int end) {
    for (var i = start; i < end; i++) {
      if (b[i] != 0) return false;
    }
    return true;
  }
}

class _CappedBytesSink implements Sink<List<int>> {
  _CappedBytesSink(this._maxBytes, this._uri);

  final int _maxBytes;
  final Uri _uri;
  final BytesBuilder _builder = BytesBuilder(copy: false);
  var _total = 0;

  @override
  void add(List<int> data) {
    _total += data.length;
    if (_total > _maxBytes) {
      throw HttpFetchException(
        _uri,
        'Decompressed gzip payload exceeded max byte cap ($_maxBytes bytes).',
      );
    }
    _builder.add(data);
  }

  @override
  void close() {}

  Uint8List takeBytes() => _builder.takeBytes();
}

/// Adapts [HttpFetcher] to `package:http` [http.BaseClient] so `UrlChecker`
/// inherits SSRF protection, timeouts, byte caps, and optional GET caching.
class FetcherHttpClient extends http.BaseClient {
  FetcherHttpClient(this._fetcher, {this.cache});

  final HttpFetcher _fetcher;
  final Map<Uri, FetchedResponse>? cache;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final method = request.method.toUpperCase();
    if (method == 'HEAD') {
      final head = await _fetcher.head(request.url);
      return http.StreamedResponse(
        const Stream<List<int>>.empty(),
        head.statusCode,
        headers: head.headers,
        request: request,
      );
    }

    final isConditional = request.headers.keys.any(
      (String k) => k.toLowerCase() == 'if-none-match',
    );
    final fetched = await _fetchOrCached(
      request.url,
      request.headers,
      useCache: method == 'GET' && !isConditional,
    );
    return http.StreamedResponse(
      Stream<List<int>>.value(fetched.bodyBytes),
      fetched.statusCode,
      contentLength: fetched.bodyBytes.length,
      headers: fetched.headers,
      request: request,
    );
  }

  Future<FetchedResponse> _fetchOrCached(
    Uri uri,
    Map<String, String> headers, {
    required bool useCache,
  }) async {
    final activeCache = cache;
    if (useCache && activeCache != null && activeCache.containsKey(uri)) {
      return activeCache[uri]!;
    }
    final fetched = await _fetcher.fetchDecoded(uri, headers: headers);
    if (useCache && activeCache != null) {
      activeCache[uri] = fetched;
    }
    return fetched;
  }
}
