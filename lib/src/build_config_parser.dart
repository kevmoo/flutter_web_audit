import 'dart:convert';

import 'findings.dart';
import 'wrapper_detector.dart';

/// Parsed details extracted from `flutter_bootstrap.js` and landing HTML.
final class const ParsedBuildConfig({
  required final BuildConfigSummary summary,
  final String? mainWasmPath,
  final String? jsSupportRuntimePath,
  final String? mainJsPath,
  final String? fontManifestPath,
  final String? assetManifestPath,
});

/// Parses `_flutter.buildConfig` and runtime hints from `flutter_bootstrap.js`.
final class BuildConfigParser {
  const BuildConfigParser._();
  static final RegExp _buildConfigAssign = RegExp(
    r'_flutter\.buildConfig\s*=\s*\{',
  );
  static final RegExp _deferredWasmPattern = RegExp(
    r'[A-Za-z0-9_./-]*(?:\.part\.wasm|_module\d*\.wasm)',
  );
  static final RegExp _forceSingleThreadedPattern = RegExp(
    r'forceSingleThreadedSkwasm\s*:\s*true',
  );
  static final RegExp _localCanvasKitPattern = RegExp(
    r'''["']?useLocalCanvasKit["']?\s*:\s*(true|false)''',
  );
  static final RegExp _canvasKitBaseUrlPattern = RegExp(
    r'''["']?canvasKitBaseUrl["']?\s*:\s*["']([^"']+)["']''',
  );

  /// Parses [bootstrapBody] and optional [indexHtml] / [mjsBody] hints.
  static ParsedBuildConfig parse({
    required String bootstrapBody,
    String indexHtml = '',
    String mjsBody = '',
    Uri? baseUri,
    bool hasHashedAssets = false,
    bool hasPrecacheManifest = false,
  }) {
    final jsonMap = _extractBuildConfigJson(bootstrapBody);
    final builds = _extractBuilds(jsonMap);
    final wasmHashes = _extractWasmHashes(jsonMap);
    final deferredHints = _findDeferredWasmHints(
      bootstrapBody: bootstrapBody,
      mjsBody: mjsBody,
      wasmHashes: wasmHashes,
    );

    final paths = _extractArtifactPaths(jsonMap, builds);
    final directLegacyJsPath = jsonMap == null && indexHtml.isNotEmpty
        ? WrapperDetector.detect(
            indexHtml,
            baseUri: baseUri,
          ).directLegacyDartJsPath
        : null;
    final mainJsPath = paths.mainJsPath ?? directLegacyJsPath;
    final compileTargets = _collectField(builds, 'compileTarget');
    if (directLegacyJsPath != null && !compileTargets.contains('dart2js')) {
      compileTargets.add('dart2js');
    }
    final renderers = _collectField(builds, 'renderer');
    final hasDart2Wasm =
        paths.mainWasmPath != null || compileTargets.contains('dart2wasm');
    final hasDart2Js = mainJsPath != null || compileTargets.contains('dart2js');
    final useLocalCanvasKit = _extractUseLocalCanvasKit(
      jsonMap,
      bootstrapBody,
      indexHtml,
    );
    final canvasKitBaseUrl = _extractCanvasKitBaseUrl(
      jsonMap,
      bootstrapBody,
      indexHtml,
    );
    final forceSingleThreaded =
        _forceSingleThreadedPattern.hasMatch(bootstrapBody) ||
        _forceSingleThreadedPattern.hasMatch(indexHtml);

    final summary = BuildConfigSummary(
      engineRevision: _nonEmptyString(jsonMap?['engineRevision']),
      compileTargets: compileTargets,
      renderers: renderers,
      hasDart2Wasm: hasDart2Wasm,
      hasDart2Js: hasDart2Js,
      useLocalCanvasKit: useLocalCanvasKit,
      canvasKitBaseUrl: canvasKitBaseUrl,
      wasmHashesCount: wasmHashes.length,
      deferredWasmSplitDetected: deferredHints.isNotEmpty,
      deferredWasmHints: deferredHints,
      forceSingleThreadedSkwasm: forceSingleThreaded,
      usesContentHash: hasHashedAssets || hasPrecacheManifest,
    );

    return ParsedBuildConfig(
      summary: summary,
      mainWasmPath: paths.mainWasmPath,
      jsSupportRuntimePath: paths.jsSupportRuntimePath,
      mainJsPath: mainJsPath,
      fontManifestPath: paths.fontManifestPath,
      assetManifestPath: paths.assetManifestPath,
    );
  }

  static Map<String, Object?>? _extractBuildConfigJson(String bootstrapBody) {
    final match = _buildConfigAssign.firstMatch(bootstrapBody);
    if (match == null) return null;
    final startIdx = match.end - 1;
    final rawObject = _sliceBalancedObject(bootstrapBody, startIdx);
    if (rawObject == null) return null;
    try {
      final decoded = jsonDecode(rawObject);
      return decoded is Map<String, Object?> ? decoded : null;
    } on FormatException {
      return null;
    }
  }

  static String? _sliceBalancedObject(String input, int start) {
    var depth = 0;
    var i = start;
    while (i < input.length) {
      final code = input.codeUnitAt(i);
      if (code == 0x22) {
        i = _skipJsonString(input, i + 1);
        continue;
      }
      if (code == 0x7b) {
        depth++;
      } else if (code == 0x7d) {
        depth--;
        if (depth == 0) return input.substring(start, i + 1);
      }
      i++;
    }
    return null;
  }

  static int _skipJsonString(String input, int start) {
    var i = start;
    while (i < input.length) {
      final code = input.codeUnitAt(i);
      if (code == 0x5c) {
        i += 2;
        continue;
      }
      if (code == 0x22) return i + 1;
      i++;
    }
    return input.length;
  }

  static List<Map<String, Object?>> _extractBuilds(
    Map<String, Object?>? jsonMap,
  ) {
    final raw = jsonMap?['builds'];
    if (raw is! List<Object?>) return const <Map<String, Object?>>[];
    return raw.whereType<Map<String, Object?>>().toList();
  }

  static Map<String, Object?> _extractWasmHashes(
    Map<String, Object?>? jsonMap,
  ) {
    final raw = jsonMap?['wasmHashes'];
    return raw is Map<String, Object?> ? raw : const <String, Object?>{};
  }

  static List<String> _collectField(
    List<Map<String, Object?>> builds,
    String key,
  ) {
    final seen = <String>{};
    for (final build in builds) {
      final val = _nonEmptyString(build[key]);
      if (val != null) seen.add(val);
    }
    return seen.toList();
  }

  static ({
    String? mainWasmPath,
    String? jsSupportRuntimePath,
    String? mainJsPath,
    String? fontManifestPath,
    String? assetManifestPath,
  })
  _extractArtifactPaths(
    Map<String, Object?>? jsonMap,
    List<Map<String, Object?>> builds,
  ) {
    String? mainWasm;
    String? jsSupport;
    String? mainJs;
    for (final build in builds) {
      mainWasm ??= _cleanRelPath(build['mainWasmPath']);
      jsSupport ??= _cleanRelPath(build['jsSupportRuntimePath']);
      mainJs ??= _cleanRelPath(build['mainJsPath']);
    }
    mainWasm ??= _cleanRelPath(jsonMap?['mainWasmPath']);
    jsSupport ??= _cleanRelPath(jsonMap?['jsSupportRuntimePath']);
    mainJs ??= _cleanRelPath(jsonMap?['mainJsPath']);
    final fontManifest = _resolveManifestPath(jsonMap?['fontManifest']);
    final assetManifest = _resolveManifestPath(jsonMap?['assetManifest']);
    return (
      mainWasmPath: mainWasm,
      jsSupportRuntimePath: jsSupport,
      mainJsPath: mainJs,
      fontManifestPath: fontManifest,
      assetManifestPath: assetManifest,
    );
  }

  static String? _resolveManifestPath(Object? raw) {
    final clean = _cleanRelPath(raw);
    if (clean == null) return null;
    return clean.startsWith('assets/') ? clean : 'assets/$clean';
  }

  static bool? _extractUseLocalCanvasKit(
    Map<String, Object?>? jsonMap,
    String bootstrapBody,
    String indexHtml,
  ) {
    final fromConfig = jsonMap?['useLocalCanvasKit'];
    if (fromConfig is bool) return fromConfig;
    final match =
        _localCanvasKitPattern.firstMatch(bootstrapBody) ??
        _localCanvasKitPattern.firstMatch(indexHtml);
    if (match == null) return null;
    return match.group(1) == 'true';
  }

  static String? _extractCanvasKitBaseUrl(
    Map<String, Object?>? jsonMap,
    String bootstrapBody,
    String indexHtml,
  ) {
    final fromConfig = _nonEmptyString(jsonMap?['canvasKitBaseUrl']);
    if (fromConfig != null) return fromConfig;
    final match =
        _canvasKitBaseUrlPattern.firstMatch(indexHtml) ??
        _canvasKitBaseUrlPattern.firstMatch(bootstrapBody);
    return _nonEmptyString(match?.group(1));
  }

  static List<String> _findDeferredWasmHints({
    required String bootstrapBody,
    required String mjsBody,
    required Map<String, Object?> wasmHashes,
  }) {
    final hints = <String>{};
    for (final key in wasmHashes.keys) {
      if (_deferredWasmPattern.hasMatch(key)) hints.add(key);
    }
    _collectMatches(bootstrapBody, hints);
    _collectMatches(mjsBody, hints);
    return hints.take(5).toList();
  }

  static void _collectMatches(String source, Set<String> into) {
    if (source.isEmpty) return;
    for (final match in _deferredWasmPattern.allMatches(source)) {
      final token = match.group(0);
      if (token != null && token.isNotEmpty) into.add(token);
      if (into.length >= 5) return;
    }
  }

  static String? _cleanRelPath(Object? raw) {
    final val = _nonEmptyString(raw);
    if (val == null) return null;
    return val.replaceFirst(RegExp(r'^(\./|/)+'), '');
  }

  static String? _nonEmptyString(Object? raw) {
    if (raw is! String) return null;
    final trimmed = raw.trim();
    return trimmed.isEmpty ? null : trimmed;
  }
}
