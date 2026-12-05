part of 'cdp_probe.dart';

sealed class const _ColdPassResult();

final class const _ColdPassCompleted({
  required final String finalUrl,
  final String? landingServerHeader,
  required final bool flutterReady,
  required final String? detectedIframeUrl,
  required final List<String> detectedIframeUrls,
  required final RuntimeFingerprint runtime,
  required final ColdBootMetrics coldBoot,
  required final A11yProbeSummary a11y,
}) extends _ColdPassResult;

final class const _ColdPassRedirect({
  required final Uri followIframeUri,
  required final List<String> detectedIframeUrls,
}) extends _ColdPassResult;

final class _ReadinessSettleTracker {
  DateTime? _nonFlutterCompleteAt;
  DateTime? _htmlRendererCompleteAt;

  _ReadinessSnapshot? checkSettled(_ReadinessSnapshot snap) {
    if (snap.hasFlutterView &&
        !snap.hasCanvas &&
        snap.readyState == 'complete') {
      _htmlRendererCompleteAt ??= DateTime.now();
      if (_elapsedMs(_htmlRendererCompleteAt!) >= 4000) {
        return snap.withReady(true);
      }
    }
    if (snap.readyState == 'complete' && !snap.hasFlutterScripts) {
      _nonFlutterCompleteAt ??= DateTime.now();
      final settleMs = snap.iframes.isNotEmpty ? 900 : 2500;
      if (_elapsedMs(_nonFlutterCompleteAt!) >= settleMs) {
        return snap;
      }
    }
    return null;
  }

  static int _elapsedMs(DateTime since) =>
      DateTime.now().difference(since).inMilliseconds;
}

final class const _ReadinessSnapshot({
  required final bool ready,
  required final bool hasFlutterView,
  required final bool hasCanvas,
  required final bool hasFlutterScripts,
  required final String readyState,
  required final String? href,
  required final int? firstPostBootRafMs,
  required final List<Map<Object?, Object?>> iframes,
}) {
  const _ReadinessSnapshot.empty()
    : this(
        ready: false,
        hasFlutterView: false,
        hasCanvas: false,
        hasFlutterScripts: false,
        readyState: 'loading',
        href: null,
        firstPostBootRafMs: null,
        iframes: const <Map<Object?, Object?>>[],
      );

  factory _ReadinessSnapshot.fromMap(Map<Object?, Object?> map) {
    final rawFrames = map['iframes'];
    final frames = rawFrames is List<Object?>
        ? rawFrames.whereType<Map<Object?, Object?>>().toList()
        : const <Map<Object?, Object?>>[];
    return _ReadinessSnapshot(
      ready: map['ready'] == true,
      hasFlutterView: map['hasFlutterView'] == true,
      hasCanvas: map['hasCanvas'] == true,
      hasFlutterScripts: map['hasFlutterScripts'] == true,
      readyState: _asNonEmptyString(map['readyState']) ?? 'loading',
      href: _asNonEmptyString(map['href']),
      firstPostBootRafMs: _asIntOrNull(map['firstPostBootRafMs']),
      iframes: frames,
    );
  }

  _ReadinessSnapshot withReady(bool value) => _ReadinessSnapshot(
    ready: value,
    hasFlutterView: hasFlutterView,
    hasCanvas: hasCanvas,
    hasFlutterScripts: hasFlutterScripts,
    readyState: readyState,
    href: href,
    firstPostBootRafMs: firstPostBootRafMs,
    iframes: iframes,
  );
}

Uri _resolveNavigatedUri(String? href, Uri fallback) {
  if (href == null || href.isEmpty || href == 'about:blank') {
    return fallback;
  }
  final parsed = Uri.tryParse(href);
  if (parsed == null || !parsed.hasScheme) return fallback;
  return parsed;
}

ColdBootMetrics _buildColdBootMetrics({
  required ChromeCdpSession session,
  required Map<Object?, Object?> rawFp,
  required Map<String, num> perfMetrics,
  required int? skwasmLinearHeapBytes,
}) {
  final longTasks = _extractIntList(rawFp['longTasks']);
  var totalLongMs = 0;
  var maxLongMs = 0;
  for (final ms in longTasks) {
    totalLongMs += ms;
    if (ms > maxLongMs) maxLongMs = ms;
  }

  final failedCount = session.requests
      .where((CdpNetworkRecord r) => r.failure != null)
      .length;
  final jsHeap = perfMetrics['JSHeapUsedSize']?.round();
  final totalWire = _sumNetworkWireBytes(session.requests);

  return ColdBootMetrics(
    wireBytes: totalWire,
    requestCount: session.requests.length,
    failedRequestCount: failedCount,
    duplicateAssetUrls: findDuplicateAssetUrls(session.requests),
    topAssets: extractTopColdAssets(session.requests, totalWire),
    flutterViewMountMs: _asIntOrNull(rawFp['flutterViewMountMs']),
    canvasMountMs: _asIntOrNull(rawFp['canvasMountMs']),
    firstPostBootRafMs: _asIntOrNull(rawFp['firstPostBootRafMs']),
    jsHeapUsedBytes: jsHeap,
    skwasmLinearHeapBytes: skwasmLinearHeapBytes,
    longTaskCount: longTasks.length,
    totalLongTaskMs: totalLongMs,
    maxLongTaskMs: maxLongMs,
    consoleErrorCount: session.consoleErrors.length,
    consoleErrors: List<String>.unmodifiable(session.consoleErrors),
  );
}

/// Ranks the largest non-cached cold-boot network transfers by wire bytes.
List<TopColdAsset> extractTopColdAssets(
  List<CdpNetworkRecord> requests,
  int totalWireBytes,
) {
  final ranked =
      requests
          .where(
            (CdpNetworkRecord r) => !r.isFromCache && r.encodedDataLength > 0,
          )
          .toList()
        ..sort(
          (CdpNetworkRecord a, CdpNetworkRecord b) =>
              b.encodedDataLength.compareTo(a.encodedDataLength),
        );
  return ranked.take(8).map((CdpNetworkRecord r) {
    final pct = totalWireBytes > 0
        ? ((r.encodedDataLength / totalWireBytes) * 1000).round() / 10.0
        : null;
    return TopColdAsset(
      url: r.url,
      path: r.path,
      wireBytes: r.encodedDataLength,
      category: _classifyColdAssetCategory(r),
      mimeType: r.mimeType,
      percentOfColdBoot: pct,
    );
  }).toList();
}

String _classifyColdAssetCategory(CdpNetworkRecord r) {
  final path = r.path.toLowerCase();
  final fileName = path.split('/').last;
  final mime = (r.mimeType ?? '').toLowerCase();
  if (_isEngineRuntimeAsset(path, fileName)) return 'engine';
  if (_isAppCodeAsset(fileName, mime)) return 'app_code';
  if (mime.startsWith('image/') || _imageUrlPattern.hasMatch(r.url)) {
    return 'image';
  }
  if (mime.contains('font') || _fontUrlPattern.hasMatch(r.url)) return 'font';
  if (mime.contains('javascript') || _scriptUrlPattern.hasMatch(r.url)) {
    return 'script';
  }
  return 'other';
}

bool _isEngineRuntimeAsset(String lowerPath, String fileName) {
  const engineFiles = <String>{
    'skwasm.wasm',
    'skwasm.js',
    'skwasm_heavy.wasm',
    'skwasm_heavy.js',
    'canvaskit.wasm',
    'canvaskit.js',
  };
  if (engineFiles.contains(fileName)) return true;
  return lowerPath.contains('/canvaskit/') ||
      lowerPath.contains('/flutter-canvaskit/');
}

bool _isAppCodeAsset(String fileName, String lowerMime) =>
    fileName.startsWith('main.dart') ||
    RuntimeFingerprint._isMainDartJsPath(fileName) ||
    fileName == 'flutter_bootstrap.js' ||
    fileName == 'flutter.js' ||
    fileName.endsWith('.wasm') ||
    lowerMime == 'application/wasm';

String? _extractLandingServerHeader(
  List<CdpNetworkRecord> requests,
  Uri effectiveUri,
) {
  for (final r in requests) {
    if (r.serverHeader == null) continue;
    final recUri = Uri.tryParse(r.url);
    if (recUri != null &&
        recUri.host.toLowerCase() == effectiveUri.host.toLowerCase()) {
      return r.serverHeader;
    }
  }
  return null;
}

WarmReloadMetrics _buildWarmReloadMetrics({
  required int coldWireBytes,
  required List<CdpNetworkRecord> requests,
  required Map<Object?, Object?> rawFp,
  Uri? targetUri,
}) {
  var fromDisk = 0;
  var fromMemory = 0;
  var fromSw = 0;
  var reval304 = 0;
  var uncached = 0;

  for (final r in requests) {
    switch (r) {
      case CdpNetworkRecord(fromServiceWorker: true):
        fromSw++;
      case CdpNetworkRecord(fromMemoryCache: true):
        fromMemory++;
      case CdpNetworkRecord(fromDiskCache: true):
        fromDisk++;
      case CdpNetworkRecord(status: 304):
        reval304++;
      case CdpNetworkRecord(status: 200):
        uncached++;
    }
  }

  final entrypointCache = _detectEntrypointDiskCacheMaxAge(requests, targetUri);

  return WarmReloadMetrics(
    coldWireBytes: coldWireBytes,
    warmWireBytes: _sumNetworkWireBytes(requests),
    requestCount: requests.length,
    fromDiskCacheCount: fromDisk,
    fromMemoryCacheCount: fromMemory,
    fromServiceWorkerCount: fromSw,
    revalidated304Count: reval304,
    uncachedNetworkCount: uncached,
    entrypointDiskCachedWithMaxAge: entrypointCache.cachedWithMaxAge,
    entrypointCacheControl: entrypointCache.cacheControl,
    flutterViewMountMs: _asIntOrNull(rawFp['flutterViewMountMs']),
    canvasMountMs: _asIntOrNull(rawFp['canvasMountMs']),
    firstPostBootRafMs: _asIntOrNull(rawFp['firstPostBootRafMs']),
  );
}

({bool cachedWithMaxAge, String? cacheControl})
_detectEntrypointDiskCacheMaxAge(
  List<CdpNetworkRecord> requests,
  Uri? targetUri,
) {
  for (final r in requests) {
    if (!r.fromDiskCache || r.cacheControl == null) continue;
    if (!_isEntrypointRequest(r, targetUri)) continue;
    final directives = CacheDirectives.parse(r.cacheControl);
    if (!directives.noCache && (directives.maxAge ?? 0) > 0) {
      return (cachedWithMaxAge: true, cacheControl: r.cacheControl);
    }
  }
  return (cachedWithMaxAge: false, cacheControl: null);
}

bool _isEntrypointRequest(CdpNetworkRecord r, Uri? targetUri) {
  if (targetUri != null) {
    final recHost = Uri.tryParse(r.url)?.host.toLowerCase();
    if (recHost != targetUri.host.toLowerCase()) return false;
  }
  final lowerPath = r.path.toLowerCase();
  if (lowerPath.endsWith('/flutter_bootstrap.js') ||
      lowerPath.endsWith('/index.html') ||
      lowerPath.endsWith('/')) {
    return true;
  }
  return targetUri != null && r.path == targetUri.path;
}

int _sumNetworkWireBytes(List<CdpNetworkRecord> requests) {
  var total = 0;
  for (final r in requests) {
    if (!r.isFromCache && r.encodedDataLength > 0) {
      total += r.encodedDataLength;
    }
  }
  return total;
}

A11yProbeSummary _assembleA11ySummary({
  required ({bool placeholderFound, bool activated}) activation,
  required List<Map<String, Object?>> axNodes,
  required Map<Object?, Object?> dom,
  required List<KeyboardStep> keyboardSteps,
  required ({bool trapped, String? element}) trap,
  required List<String> silentBlurs,
  required List<FocusContrastSample> focusSamples,
}) {
  final axInfo = _extractAxTreeInfo(axNodes);
  final roles = <String>{
    ...axInfo.roles,
    ..._extractStringList(dom['domRoles']),
  };
  final presentStructural = _structuralRoles.where(roles.contains).toList();
  final missingStructural = _structuralRoles
      .where((String r) => !roles.contains(r))
      .toList();

  final allLabels = <String>{
    ...axInfo.names,
    ..._extractStringList(dom['candidateLabels']),
  };
  final stuttered = dedupeStutteredLabels(allLabels);

  final unlabeled = _extractUnlabeledInputs(dom['unlabeledInputs']);
  final unlabeledInteractive = findUnlabeledInteractiveControls(axNodes);
  final smallTargets = _extractSmallHitTargets(dom['smallTargets']);
  final offscreenIme = _extractOffscreenImeInputs(dom['textEditingInputs']);

  return A11yProbeSummary(
    semanticsPlaceholderFound: activation.placeholderFound,
    semanticsActivated: activation.activated,
    semanticsHostFound: dom['semanticsHostFound'] == true,
    domSemanticsNodeCount: _asIntOrNull(dom['domSemanticsNodeCount']) ?? 0,
    axTreeNodeCount: axNodes.length,
    axNonIgnoredNodeCount: axInfo.nonIgnoredCount,
    presentStructuralRoles: presentStructural,
    missingStructuralRoles: missingStructural,
    stutteredLabels: stuttered,
    unlabeledInputCount: unlabeled.length,
    unlabeledInputs: unlabeled,
    unlabeledInteractiveCount: unlabeledInteractive.length,
    unlabeledInteractiveControls: unlabeledInteractive,
    smallHitTargetCount: smallTargets.length,
    smallHitTargets: smallTargets,
    hasRootWrappingMenubar: dom['hasRootWrappingMenubar'] == true,
    offscreenImeInputs: offscreenIme,
    focusableCount: _asIntOrNull(dom['focusableCount']) ?? 0,
    keyboardSteps: keyboardSteps,
    keyboardTrapDetected: trap.trapped,
    keyboardTrapElement: trap.element,
    silentReparentBlurCount: silentBlurs.length,
    silentReparentBlurs: silentBlurs,
    focusContrastSamples: focusSamples,
  );
}

/// Finds focusable, non-disabled interactive Chrome AXNodes missing an
/// accessible name, annotating tooltip-style wrapper ancestors when present.
List<UnlabeledInteractiveControl> findUnlabeledInteractiveControls(
  List<Map<String, Object?>> axNodes,
) {
  final indexed = _indexAxNodes(axNodes);
  final out = <UnlabeledInteractiveControl>[];
  for (final node in axNodes) {
    final role = _unlabeledFocusableInteractiveRole(node);
    if (role == null) continue;
    final nodeId = _asNonEmptyString(node['nodeId']) ?? '';
    final ancestorLabel = _findWrapperAncestorLabel(nodeId, indexed);
    out.add(
      UnlabeledInteractiveControl(
        role: role,
        nodeId: nodeId,
        ancestorLabel: ancestorLabel,
      ),
    );
  }
  return out;
}

typedef _AxTreeIndex = ({
  Map<String, Map<String, Object?>> byId,
  Map<String, String> parentById,
  Map<String, int> childCountById,
});

_AxTreeIndex _indexAxNodes(List<Map<String, Object?>> axNodes) {
  final byId = <String, Map<String, Object?>>{};
  final parentById = <String, String>{};
  for (final node in axNodes) {
    final id = _asNonEmptyString(node['nodeId']);
    if (id == null) continue;
    byId[id] = node;
    final parentId = _asNonEmptyString(node['parentId']);
    if (parentId != null) parentById[id] = parentId;
    final children = node['childIds'];
    if (children is List<Object?>) {
      for (final child in children) {
        final childId = _asNonEmptyString(child);
        if (childId != null) parentById.putIfAbsent(childId, () => id);
      }
    }
  }
  return (
    byId: byId,
    parentById: parentById,
    childCountById: _countNonIgnoredChildren(byId, parentById),
  );
}

Map<String, int> _countNonIgnoredChildren(
  Map<String, Map<String, Object?>> byId,
  Map<String, String> parentById,
) {
  final counts = <String, int>{};
  for (final MapEntry(key: childId, value: parentId) in parentById.entries) {
    if (byId[childId]?['ignored'] == true) continue;
    counts[parentId] = (counts[parentId] ?? 0) + 1;
  }
  return counts;
}

String? _unlabeledFocusableInteractiveRole(Map<String, Object?> node) {
  if (node['ignored'] == true) return null;
  final role = _extractAxValue(node['role'])?.toLowerCase();
  if (role == null || !_interactiveAxRoles.contains(role)) return null;
  if (!_isAxPropertyTrue(node, 'focusable')) return null;
  if (_isAxPropertyTrue(node, 'disabled') ||
      _isAxPropertyTrue(node, 'hidden')) {
    return null;
  }
  final name = _extractAxValue(node['name']);
  return name == null ? role : null;
}

bool _isAxPropertyTrue(Map<String, Object?> node, String propertyName) {
  final props = node['properties'];
  if (props is! List<Object?>) return false;
  for (final item in props.whereType<Map<Object?, Object?>>()) {
    if (item['name'] != propertyName) continue;
    final valueMap = item['value'];
    if (valueMap is Map<Object?, Object?>) {
      return valueMap['value'] == true;
    }
  }
  return false;
}

const int _maxWrapperChildCount = 2;
const int _maxWrapperCollapsedLabelLength = 200;
const int _maxWrapperLabelLength = 80;

String? _findWrapperAncestorLabel(String nodeId, _AxTreeIndex indexed) {
  var currentId = nodeId;
  for (var depth = 0; depth < 2; depth++) {
    final parentId = indexed.parentById[currentId];
    if (parentId == null) return null;
    final parent = indexed.byId[parentId];
    if (parent == null || !_isSingleControlWrapper(parentId, parent, indexed)) {
      return null;
    }
    final rawLabel = _extractAxValue(parent['name']);
    if (rawLabel != null) return _normalizeWrapperLabel(rawLabel);
    currentId = parentId;
  }
  return null;
}

bool _isSingleControlWrapper(
  String parentId,
  Map<String, Object?> node,
  _AxTreeIndex indexed,
) {
  final role = _extractAxValue(node['role'])?.toLowerCase();
  if (role == null || !_wrapperAxRoles.contains(role)) return false;
  return (indexed.childCountById[parentId] ?? 0) <= _maxWrapperChildCount;
}

String? _normalizeWrapperLabel(String rawLabel) {
  final normalized = rawLabel.replaceAll(_whitespaceRunPattern, ' ').trim();
  if (normalized.length > _maxWrapperCollapsedLabelLength) return null;
  if (normalized.length <= _maxWrapperLabelLength) return normalized;
  var end = _maxWrapperLabelLength - 3;
  if (_isLeadSurrogate(normalized.codeUnitAt(end - 1))) end--;
  return '${normalized.substring(0, end)}...';
}

bool _isLeadSurrogate(int codeUnit) => codeUnit >= 0xD800 && codeUnit <= 0xDBFF;

List<SmallHitTarget> _extractSmallHitTargets(Object? raw) {
  if (raw is! List<Object?>) return const <SmallHitTarget>[];
  final out = <SmallHitTarget>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final w = _asIntOrNull(item['width']) ?? 0;
    final h = _asIntOrNull(item['height']) ?? 0;
    if (w < 4 || h < 4 || (w >= 24 && h >= 24)) continue;
    out.add(
      SmallHitTarget(
        tag: _asNonEmptyString(item['tag']) ?? 'element',
        id: _asNonEmptyString(item['id']) ?? '',
        role: _asNonEmptyString(item['role']) ?? '',
        ariaLabel: _asNonEmptyString(item['ariaLabel']) ?? '',
        width: w,
        height: h,
      ),
    );
  }
  return out;
}

({int nonIgnoredCount, Set<String> roles, Set<String> names})
_extractAxTreeInfo(List<Map<String, Object?>> axNodes) {
  var nonIgnored = 0;
  final roles = <String>{};
  final names = <String>{};
  for (final node in axNodes) {
    if (node['ignored'] == true) continue;
    nonIgnored++;
    final role = _extractAxValue(node['role'])?.toLowerCase();
    if (role != null && role.isNotEmpty) roles.add(role);
    final name = _extractAxValue(node['name']);
    if (name != null && name.length >= 3) names.add(name);
  }
  return (nonIgnoredCount: nonIgnored, roles: roles, names: names);
}

String? _extractAxValue(Object? raw) {
  if (raw is! Map<Object?, Object?>) return null;
  return _asNonEmptyString(raw['value']);
}

List<String> _extractCandidateIframes(
  List<Map<Object?, Object?>> rawFrames,
  Uri baseUri,
) {
  final ranked = <({String url, int area, bool inert})>[];
  final seen = <String>{};
  for (final frame in rawFrames) {
    final src = _asNonEmptyString(frame['src']);
    if (src == null || _isIgnoredIframeSrc(src)) continue;
    final resolved = baseUri.resolve(src).toString();
    if (!seen.add(resolved)) continue;
    final w = _asIntOrNull(frame['width']) ?? 0;
    final h = _asIntOrNull(frame['height']) ?? 0;
    ranked.add((url: resolved, area: w * h, inert: frame['inert'] == true));
  }
  ranked.sort((a, b) {
    if (a.inert != b.inert) return a.inert ? 1 : -1;
    return b.area.compareTo(a.area);
  });
  return ranked.map((e) => e.url).toList();
}

bool _isIgnoredIframeSrc(String src) {
  final lower = src.toLowerCase();
  if (lower.startsWith('about:') || lower.startsWith('javascript:')) {
    return true;
  }
  return _ignoredIframeHints.any(lower.contains);
}

Uri? _pickFollowableIframe({
  required bool allowFollowIframe,
  required bool allowCrossOriginIframe,
  required bool hasFlutterView,
  required bool flutterReady,
  required Uri targetUrl,
  required String? detectedIframeUrl,
}) {
  if (!allowFollowIframe || hasFlutterView || flutterReady) return null;
  if (detectedIframeUrl == null) return null;
  final iframeUri = Uri.tryParse(detectedIframeUrl);
  if (iframeUri == null || !iframeUri.hasScheme || iframeUri.host.isEmpty) {
    return null;
  }
  if (iframeUri.toString() == targetUrl.toString()) return null;
  if (!allowCrossOriginIframe && !_isSameOrigin(targetUrl, iframeUri)) {
    return null;
  }
  return iframeUri;
}

bool _isSameOrigin(Uri a, Uri b) =>
    a.scheme.toLowerCase() == b.scheme.toLowerCase() &&
    a.host.toLowerCase() == b.host.toLowerCase() &&
    _effectivePort(a) == _effectivePort(b);

int _effectivePort(Uri uri) {
  if (uri.hasPort) return uri.port;
  return uri.scheme.toLowerCase() == 'https' ? 443 : 80;
}

bool _isLoopbackHost(Uri uri) {
  final host = uri.host.toLowerCase();
  if (host == 'localhost' || host == '::1') return true;
  final addr = InternetAddress.tryParse(host);
  return addr != null && addr.isLoopback;
}

Map<String, Object?>? _buildClampedClip(Map<Object?, Object?> prep) {
  const pad = 4.0;
  final vw = _asDouble(prep['viewportWidth']);
  final vh = _asDouble(prep['viewportHeight']);
  final sx = _asDouble(prep['scrollX']);
  final sy = _asDouble(prep['scrollY']);
  final rawX = _asDouble(prep['x']);
  final rawY = _asDouble(prep['y']);
  final rawW = _asDouble(prep['width']);
  final rawH = _asDouble(prep['height']);
  if (rawW < 4 || rawH < 4 || vw <= 0 || vh <= 0) return null;

  final x = math.max(0.0, rawX - pad);
  final y = math.max(0.0, rawY - pad);
  final right = math.min(vw, rawX + rawW + pad);
  final bottom = math.min(vh, rawY + rawH + pad);
  final width = right - x;
  final height = bottom - y;
  if (width < 4 || height < 4) return null;
  return <String, Object?>{
    'x': x + sx,
    'y': y + sy,
    'width': width,
    'height': height,
    'scale': 1,
  };
}

KeyboardStep _keyboardStepFromMap(String key, Map<Object?, Object?> map) =>
    KeyboardStep(
      key: key,
      tag: _asNonEmptyString(map['tag']) ?? 'none',
      id: _asNonEmptyString(map['id']) ?? '',
      role: _asNonEmptyString(map['role']) ?? '',
      ariaLabel: _asNonEmptyString(map['ariaLabel']) ?? '',
      isBody: map['isBody'] == true,
      x: _asIntOrNull(map['x']) ?? 0,
      y: _asIntOrNull(map['y']) ?? 0,
      silentReparentBlurCount:
          _asIntOrNull(map['silentReparentBlurCount']) ?? 0,
    );

List<String> _extractUnlabeledInputs(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  final out = <String>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final tag = _asNonEmptyString(item['tag']) ?? 'input';
    final id = _asNonEmptyString(item['id']);
    final type = _asNonEmptyString(item['type']);
    final role = _asNonEmptyString(item['role']);
    final buf = StringBuffer(tag);
    if (id != null) buf.write('#$id');
    if (type != null) buf.write('[type=$type]');
    if (role != null) buf.write('[role=$role]');
    out.add(buf.toString());
  }
  return out;
}

List<OffscreenImeInput> _extractOffscreenImeInputs(Object? raw) {
  if (raw is! List<Object?>) return const <OffscreenImeInput>[];
  final out = <OffscreenImeInput>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final entry = OffscreenImeInput(
      tag: _asNonEmptyString(item['tag']) ?? 'input',
      x: _asIntOrNull(item['x']) ?? 0,
      y: _asIntOrNull(item['y']) ?? 0,
      width: _asIntOrNull(item['width']) ?? 0,
      height: _asIntOrNull(item['height']) ?? 0,
      isActive: item['isActive'] == true,
      ariaHidden: item['ariaHidden'] == true,
    );
    if (entry.isOffscreen) out.add(entry);
  }
  return out;
}

List<String> _extractSilentBlurs(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  final out = <String>[];
  for (final item in raw.whereType<Map<Object?, Object?>>()) {
    final target = _asNonEmptyString(item['target']) ?? 'unknown';
    final reason = _asNonEmptyString(item['reason']) ?? 'silent_blur';
    out.add('$target ($reason)');
  }
  return out;
}

Future<Map<Object?, Object?>> _evalMap(
  ChromeCdpSession session,
  String script,
) async {
  final value = await _safeEval(session, script);
  if (value is Map<Object?, Object?>) return value;
  return const <Object?, Object?>{};
}

Future<Object?> _safeEval(ChromeCdpSession session, String script) async {
  try {
    return await session.evaluate(script);
  } catch (_) {
    return null;
  }
}

Future<Map<String, num>> _safePerformanceMetrics(
  ChromeCdpSession session,
) async {
  try {
    return await session.getPerformanceMetrics();
  } on Exception {
    return const <String, num>{};
  }
}

Future<List<Map<String, Object?>>> _safeFullAxTree(
  ChromeCdpSession session,
) async {
  try {
    return await session.getFullAXTree();
  } on Exception {
    return const <Map<String, Object?>>[];
  }
}

void _safeDeleteDirectory(Directory? dir) {
  if (dir == null) return;
  try {
    if (dir.existsSync()) dir.deleteSync(recursive: true);
  } on FileSystemException {
    // Best-effort cleanup for temporary warm-reload profile directory.
  }
}

String? _asNonEmptyString(Object? value) {
  if (value is! String) return null;
  final trimmed = value.trim();
  return trimmed.isEmpty ? null : trimmed;
}

bool? _asBoolOrNull(Object? value) => value is bool ? value : null;

int? _asIntOrNull(Object? value) => value is num ? value.round() : null;

double _asDouble(Object? value) => value is num ? value.toDouble() : 0.0;

List<String> _extractStringList(Object? raw) {
  if (raw is! List<Object?>) return const <String>[];
  return raw.whereType<String>().toList();
}

List<int> _extractIntList(Object? raw) {
  if (raw is! List<Object?>) return const <int>[];
  return raw.whereType<num>().map((num n) => n.round()).toList();
}
