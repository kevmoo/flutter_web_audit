// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright
//       notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//     * Neither the name of Google LLC nor the names of its contributors may
//       be used to endorse or promote products derived from this software
//       without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;
import 'package:shelf_static/shelf_static.dart';

final RegExp _safeSnapshotLabelRe = RegExp(r'^[a-zA-Z0-9._-]+$');

/// Generates the browser/JS bootstrap script that hooks `WebAssembly`
/// instantiation and exposes `globalThis.__wasmWalk` epoch helpers.
String wasmWalkBootstrapScript({
  String coverageExportName = '__cov',
  String endpointPrefix = '/__wasm_walk',
}) {
  final encodedExport = jsonEncode(coverageExportName);
  final encodedPrefix = jsonEncode(endpointPrefix);
  return '''
(function () {
  if (globalThis.__wasmWalk) return;
  const EXPORT_NAME = $encodedExport;
  const PREFIX = $encodedPrefix;
  const seen = new WeakSet();
  const modules = [];
  const snapshots = Object.create(null);

  function countHits(bytes) {
    let hits = 0;
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] !== 0) hits++;
    }
    return hits;
  }

  function registerResult(result) {
    const inst = result && result.instance ? result.instance : result;
    if (!inst || typeof inst !== 'object' || seen.has(inst)) return result;
    const exportsObj = inst.exports;
    if (exportsObj && exportsObj[EXPORT_NAME] instanceof WebAssembly.Memory) {
      seen.add(inst);
      modules.push({ index: modules.length, memory: exportsObj[EXPORT_NAME] });
    }
    return result;
  }

  const origInstantiate = WebAssembly.instantiate;
  WebAssembly.instantiate = function (...args) {
    return origInstantiate.apply(this, args).then(registerResult);
  };

  if (typeof WebAssembly.instantiateStreaming === 'function') {
    const origStreaming = WebAssembly.instantiateStreaming;
    WebAssembly.instantiateStreaming = function (...args) {
      return origStreaming.apply(this, args).then(registerResult);
    };
  }

  WebAssembly.Instance = new Proxy(WebAssembly.Instance, {
    construct(target, args, newTarget) {
      const inst = Reflect.construct(target, args, newTarget);
      registerResult(inst);
      return inst;
    },
  });

  function requireModule(moduleIndex = 0) {
    const entry = modules[moduleIndex];
    if (!entry) {
      throw new Error('No instrumented Wasm module at index ' + moduleIndex);
    }
    return entry;
  }

  globalThis.__wasmWalk = {
    modules,
    snapshots,
    registerInstance: registerResult,
    readBitmap(moduleIndex = 0) {
      const entry = requireModule(moduleIndex);
      return new Uint8Array(entry.memory.buffer).slice();
    },
    hitCount(moduleIndex = 0) {
      const entry = requireModule(moduleIndex);
      return countHits(new Uint8Array(entry.memory.buffer));
    },
    reset(moduleIndex) {
      if (moduleIndex === undefined) {
        for (const entry of modules) {
          new Uint8Array(entry.memory.buffer).fill(0);
        }
        return;
      }
      new Uint8Array(requireModule(moduleIndex).memory.buffer).fill(0);
    },
    async snapshot(label = 'default', moduleIndex = 0) {
      const copy = this.readBitmap(moduleIndex);
      const key = moduleIndex === 0 ? label : label + '.m' + moduleIndex;
      snapshots[key] = copy;
      if (typeof fetch === 'function') {
        const base = globalThis.__wasmWalkOrigin || '';
        const url =
          base +
          PREFIX +
          '/snapshot?label=' +
          encodeURIComponent(label) +
          '&module=' +
          moduleIndex;
        await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: copy,
        });
      }
      return {
        label: key,
        hitCount: countHits(copy),
        byteLength: copy.byteLength,
      };
    },
    diff(fromLabel, toLabel) {
      const before = snapshots[fromLabel];
      const after = snapshots[toLabel];
      if (!before || !after) {
        throw new Error('Unknown snapshot label in diff()');
      }
      const newlyHitProbeIds = [];
      const len = Math.min(before.length, after.length);
      for (let i = 0; i < len; i++) {
        if (before[i] === 0 && after[i] !== 0) newlyHitProbeIds.push(i);
      }
      return {
        newlyHitCount: newlyHitProbeIds.length,
        newlyHitProbeIds,
      };
    },
  };
})();
''';
}

/// Local HTTP server for interactive Wasm walk sessions and epoch collection.
final class WalkServer {
  /// Root directory of the served web build.
  final String rootDirectory;

  /// Optional directory on disk where received snapshots are written.
  final String? snapshotDirectory;

  /// Exported Wasm coverage memory name (`__cov` by default).
  final String coverageExportName;

  final HttpServer _server;
  final Map<String, Uint8List> _snapshots;

  WalkServer._({
    required this.rootDirectory,
    required this.snapshotDirectory,
    required this.coverageExportName,
    required this._server,
    required this._snapshots,
  });

  /// Starts a [WalkServer] serving [rootDirectory] with Cross-Origin Isolation
  /// headers and automatic `/__wasm_walk/bootstrap.js` HTML injection.
  static Future<WalkServer> start({
    required String rootDirectory,
    String host = '127.0.0.1',
    int port = 8080,
    String? snapshotDirectory,
    String coverageExportName = '__cov',
  }) async {
    if (!Directory(rootDirectory).existsSync()) {
      throw FileSystemException(
        'Walk server root directory does not exist',
        rootDirectory,
      );
    }

    final snapshots = <String, Uint8List>{};
    final server = await HttpServer.bind(host, port);
    try {
      final staticHandler = createStaticHandler(
        rootDirectory,
        defaultDocument: 'index.html',
      );
      final instance = WalkServer._(
        rootDirectory: rootDirectory,
        snapshotDirectory: snapshotDirectory,
        coverageExportName: coverageExportName,
        server: server,
        snapshots: snapshots,
      );
      final handler = const Pipeline()
          .addMiddleware(_crossOriginIsolationMiddleware)
          .addHandler(
            (request) => instance._handleRequest(request, staticHandler),
          );
      shelf_io.serveRequests(server, handler);
      return instance;
    } catch (_) {
      await server.close(force: true);
      rethrow;
    }
  }

  /// Base URL of the running HTTP server.
  Uri get url => Uri(
    scheme: 'http',
    host: _server.address.host,
    port: _server.port,
    path: '/',
  );

  /// Bound TCP port.
  int get port => _server.port;

  /// Read-only view of captured epoch bitmaps keyed by label.
  Map<String, Uint8List> get snapshots => UnmodifiableMapView(_snapshots);

  /// Closes the underlying [HttpServer].
  Future<void> close({bool force = false}) => _server.close(force: force);

  Future<Response> _handleRequest(
    Request request,
    Handler staticHandler,
  ) async {
    final segments = request.url.pathSegments;
    if (segments.isNotEmpty && segments.first == '__wasm_walk') {
      return _handleWalkEndpoint(request, segments.sublist(1));
    }
    final response = await staticHandler(request);
    return _maybeInjectBootstrapScript(response);
  }

  Future<Response> _handleWalkEndpoint(
    Request request,
    List<String> subSegments,
  ) async {
    if (request.method == 'GET' &&
        subSegments.length == 1 &&
        subSegments.first == 'bootstrap.js') {
      return Response.ok(
        wasmWalkBootstrapScript(coverageExportName: coverageExportName),
        headers: {'Content-Type': 'application/javascript; charset=utf-8'},
      );
    }
    if (request.method == 'GET' &&
        subSegments.length == 1 &&
        subSegments.first == 'snapshots') {
      return _handleListSnapshots();
    }
    if (subSegments.length == 1 && subSegments.first == 'snapshot') {
      if (request.method == 'POST') return _handlePostSnapshot(request);
      if (request.method == 'GET') return _handleGetSnapshot(request);
    }
    return Response.notFound('Unknown /__wasm_walk endpoint.');
  }

  Response _handleListSnapshots() {
    final items = [
      for (final MapEntry(:key, :value) in _snapshots.entries)
        {
          'label': key,
          'bytes': value.length,
          'hitProbes': _countNonZero(value),
        },
    ];
    return _jsonResponse({'snapshots': items});
  }

  String _resolveSnapshotKey(Request request) {
    final rawLabel = request.url.queryParameters['label'] ?? 'default';
    final moduleParam =
        int.tryParse(request.url.queryParameters['module'] ?? '0') ?? 0;
    return moduleParam == 0 ? rawLabel : '$rawLabel.m$moduleParam';
  }

  Response _handleGetSnapshot(Request request) {
    final key = _resolveSnapshotKey(request);
    final bytes = _snapshots[key];
    if (bytes == null) {
      return Response.notFound('Snapshot "$key" not found.');
    }
    return Response.ok(
      bytes,
      headers: {'Content-Type': 'application/octet-stream'},
    );
  }

  Future<Response> _handlePostSnapshot(Request request) async {
    final key = _resolveSnapshotKey(request);
    if (!_safeSnapshotLabelRe.hasMatch(key)) {
      return Response.badRequest(
        body: 'Invalid snapshot label "$key" (expected [a-zA-Z0-9._-]+).',
      );
    }

    final builder = BytesBuilder(copy: false);
    await for (final chunk in request.read()) {
      builder.add(chunk);
    }
    final bytes = builder.takeBytes();
    _snapshots[key] = bytes;

    if (snapshotDirectory case final outDir?) {
      Directory(outDir).createSync(recursive: true);
      File(p.join(outDir, '$key.bin')).writeAsBytesSync(bytes);
    }

    return _jsonResponse({
      'ok': true,
      'label': key,
      'bytes': bytes.length,
      'hitProbes': _countNonZero(bytes),
    });
  }
}

Handler _crossOriginIsolationMiddleware(Handler inner) => (request) async {
  final response = await inner(request);
  return response.change(
    headers: {
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cache-Control': 'no-store',
    },
  );
};

Future<Response> _maybeInjectBootstrapScript(Response response) async {
  if (response.statusCode != 200) return response;
  final contentType = response.headers['content-type'] ?? '';
  if (!contentType.contains('text/html')) return response;

  final html = await response.readAsString();
  final updated = _injectScriptTag(html);
  final newHeaders = Map<String, Object>.from(response.headers)
    ..remove('content-length');
  return response.change(body: updated, headers: newHeaders);
}

String _injectScriptTag(String html) {
  const tag = '<script src="/__wasm_walk/bootstrap.js"></script>';
  if (html.contains('/__wasm_walk/bootstrap.js')) return html;
  final headMatch = RegExp(
    '<head[^>]*>',
    caseSensitive: false,
  ).firstMatch(html);
  if (headMatch != null) {
    final before = html.substring(0, headMatch.end);
    final after = html.substring(headMatch.end);
    return '$before$tag$after';
  }
  return '$tag$html';
}

Response _jsonResponse(Map<String, Object?> payload) => Response.ok(
  jsonEncode(payload),
  headers: {'Content-Type': 'application/json; charset=utf-8'},
);

int _countNonZero(Uint8List bytes) {
  var count = 0;
  for (var i = 0; i < bytes.length; i++) {
    if (bytes[i] != 0) count += 1;
  }
  return count;
}
