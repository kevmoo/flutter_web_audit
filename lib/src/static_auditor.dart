import 'dart:convert';
import 'dart:typed_data';

import 'build_config_parser.dart';
import 'findings.dart';
import 'http_fetcher.dart';
import 'url_checker.dart';
import 'wasm_inspector.dart';
import 'wrapper_detector.dart';

/// Tier 0 pure-HTTP static auditor for deployed Flutter web applications.
class StaticAuditor {
  StaticAuditor({
    HttpFetcher? fetcher,
    this.requireWasm = true,
    this.strictContentHash = false,
    this.allowPrivateIps = false,
    this.timeout = const Duration(seconds: 15),
  }) : _fetcher =
           fetcher ??
           HttpFetcher(allowPrivateIps: allowPrivateIps, timeout: timeout),
       _ownsFetcher = fetcher == null;

  final HttpFetcher _fetcher;
  final bool _ownsFetcher;
  final bool requireWasm;
  final bool strictContentHash;
  final bool allowPrivateIps;
  final Duration timeout;

  static const int _maxProbedFonts = 12;
  static const int _largeWasmBrotliBytes = 1536 * 1024;
  static const int _largeFontTotalBytes = 512 * 1024;
  static const int _largeImportedStringsBytes = 256 * 1024;
  static const int _svgWarnBytes = 64 * 1024;
  static const int _svgInfoBytes = 16 * 1024;

  static final RegExp _jsSourceMapComment = RegExp(
    r'//[ \t]*[#@][ \t]*sourceMappingURL=([^\s*]+)',
  );

  void close() {
    if (_ownsFetcher) {
      _fetcher.close();
    }
  }

  /// Audits [rawUrl] using pure HTTP probes, Wasm binary inspection, and
  /// manifest analysis without launching a browser.
  Future<StaticAuditReport> audit(String rawUrl) async {
    final targetUri = _parseTargetUri(rawUrl);
    final landingResp = await _fetcher.fetchDecoded(targetUri);
    final findings = <AuditFinding>[];

    if (landingResp.statusCode >= 400) {
      return _httpErrorReport(rawUrl, landingResp, findings);
    }

    final baseUri = _directoryBaseUri(landingResp.finalUri);
    final wrapper = WrapperDetector.detect(landingResp.body);
    _recordWrapperFindings(wrapper, findings);

    if (wrapper.needsTier1WrapperResolution) {
      final headers = _buildSecurityHeaders(
        landingResp.headers,
        _detectPlatformFromHeaders(landingResp.headers),
      );
      return StaticAuditReport(
        url: rawUrl,
        finalUrl: landingResp.finalUri.toString(),
        wrapperKind: wrapper.kind.wireName,
        needsTier1WrapperResolution: true,
        wrapperDetails: wrapper.toJson(),
        headers: headers,
        findings: findings,
      );
    }

    final cache = <Uri, FetchedResponse>{
      landingResp.finalUri: landingResp,
      baseUri.resolve('index.html'): landingResp,
    };
    final checkReport = await _runUrlChecker(baseUri, cache);
    final artifacts = checkReport.artifacts;
    final usesContentHash =
        (artifacts?.hasHashedAssets ?? false) ||
        (artifacts?.hasPrecacheManifest ?? false);

    final headers = _buildSecurityHeaders(
      landingResp.headers,
      checkReport.detectedPlatform,
    );

    final bootstrapBody = artifacts?.bootstrapResponse?.body ?? '';
    final parsedInitial = BuildConfigParser.parse(
      bootstrapBody: bootstrapBody,
      indexHtml: landingResp.body,
      hasHashedAssets: artifacts?.hasHashedAssets ?? false,
      hasPrecacheManifest: artifacts?.hasPrecacheManifest ?? false,
    );

    final mjsResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsedInitial.jsSupportRuntimePath,
      cache: cache,
    );
    final parsed = mjsResp == null
        ? parsedInitial
        : BuildConfigParser.parse(
            bootstrapBody: bootstrapBody,
            indexHtml: landingResp.body,
            mjsBody: mjsResp.body,
            hasHashedAssets: artifacts?.hasHashedAssets ?? false,
            hasPrecacheManifest: artifacts?.hasPrecacheManifest ?? false,
          );

    final wasmResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsed.mainWasmPath,
      cache: cache,
    );
    final jsResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsed.mainJsPath,
      cache: cache,
    );

    final payloadSizes = await _measurePayloadSizes(
      baseUri: baseUri,
      parsed: parsed,
      wasmResp: wasmResp,
      mjsResp: mjsResp,
      jsResp: jsResp,
      findings: findings,
    );

    _translateUrlCheckFindings(
      checkReport: checkReport,
      usesContentHash: usesContentHash,
      payloadSizes: payloadSizes,
      findings: findings,
    );
    _recordBuildAndHeaderFindings(parsed.summary, headers, findings);

    final wasmInspection = _inspectWasm(wasmResp?.bodyBytes, findings);
    final fontAudit = await _auditFonts(
      baseUri: baseUri,
      fontManifestPath: parsed.fontManifestPath ?? 'assets/FontManifest.json',
      cache: cache,
      embeddedTtfCount: wasmInspection?.stringBloat.embeddedTtfCount ?? 0,
      findings: findings,
    );
    final sourceMaps = await _probeSourceMaps(
      baseUri: baseUri,
      parsed: parsed,
      wasmInspection: wasmInspection,
      mjsResp: mjsResp,
      jsResp: jsResp,
      findings: findings,
    );

    return StaticAuditReport(
      url: rawUrl,
      finalUrl: landingResp.finalUri.toString(),
      wrapperKind: wrapper.kind.wireName,
      needsTier1WrapperResolution: false,
      wrapperDetails: _shouldIncludeWrapperDetails(wrapper)
          ? wrapper.toJson()
          : null,
      buildConfig: parsed.summary,
      headers: headers,
      payloadSizes: payloadSizes,
      wasmInspection: wasmInspection,
      fontAudit: fontAudit,
      sourceMaps: sourceMaps,
      findings: findings,
    );
  }

  static StaticAuditReport _httpErrorReport(
    String rawUrl,
    FetchedResponse landingResp,
    List<AuditFinding> findings,
  ) {
    final headers = _buildSecurityHeaders(
      landingResp.headers,
      _detectPlatformFromHeaders(landingResp.headers),
    );
    findings.add(
      AuditFinding(
        id: 'HTTP-01',
        severity: FindingSeverity.fail,
        owner: FindingOwner.app,
        category: 'http',
        title: 'Landing URL returned HTTP ${landingResp.statusCode}',
        detail:
            '${landingResp.finalUri} responded with HTTP '
            '${landingResp.statusCode}.',
        remediation:
            'Verify the target URL path and server routing configuration.',
      ),
    );
    return StaticAuditReport(
      url: rawUrl,
      finalUrl: landingResp.finalUri.toString(),
      wrapperKind: WrapperKind.unknown.wireName,
      needsTier1WrapperResolution: false,
      headers: headers,
      findings: findings,
    );
  }

  static Uri _parseTargetUri(String rawUrl) {
    final trimmed = rawUrl.trim();
    final parsed = Uri.tryParse(trimmed);
    if (parsed == null || !parsed.hasScheme || parsed.host.isEmpty) {
      throw FormatException('Invalid target URL: "$rawUrl"');
    }
    return parsed;
  }

  static Uri _directoryBaseUri(Uri finalUri) {
    var path = finalUri.path;
    if (path.endsWith('/index.html')) {
      path = path.substring(0, path.length - 'index.html'.length);
    } else if (!path.endsWith('/')) {
      path = '$path/';
    }
    return finalUri.replace(path: path, query: '', fragment: '');
  }

  static bool _shouldIncludeWrapperDetails(WrapperDetectionResult wrapper) =>
      wrapper.hasRocketLoader || wrapper.iframes.isNotEmpty;

  static HostPlatform _detectPlatformFromHeaders(Map<String, String> headers) {
    final vary = (headers['vary'] ?? '').toLowerCase();
    return vary.contains('x-fh-requested-host')
        ? HostPlatform.firebase
        : HostPlatform.generic;
  }

  static SecurityHeadersSummary _buildSecurityHeaders(
    Map<String, String> headers,
    HostPlatform platform,
  ) {
    final coop = headers['cross-origin-opener-policy']?.trim();
    final coep = headers['cross-origin-embedder-policy']?.trim();
    final coopVal = coop?.split(';').first.trim().toLowerCase();
    final coepVal = coep?.split(';').first.trim().toLowerCase();
    final isolated =
        coopVal == 'same-origin' &&
        (coepVal == 'require-corp' || coepVal == 'credentialless');
    return SecurityHeadersSummary(
      detectedPlatform: platform.name,
      coop: coop,
      coep: coep,
      crossOriginIsolated: isolated,
    );
  }

  void _recordWrapperFindings(
    WrapperDetectionResult wrapper,
    List<AuditFinding> findings,
  ) {
    if (wrapper.hasRocketLoader) {
      findings.add(
        AuditFinding(
          id: 'WR-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'wrapper',
          title: 'Cloudflare Rocket Loader detected',
          detail:
              'Landing HTML includes Rocket Loader '
              '(${wrapper.rocketLoaderRewrittenScripts} rewritten script(s)), '
              'which defers and can break Flutter web bootstrap execution.',
          remediation:
              'Disable Rocket Loader for the Flutter app path or domain.',
        ),
      );
    }
    for (final iframe in wrapper.iframes) {
      _recordIframeFinding(iframe, findings);
    }
    if (wrapper.needsTier1WrapperResolution) {
      final hint = wrapper.spaShellHint != null
          ? ' (${wrapper.spaShellHint})'
          : '';
      findings.add(
        AuditFinding(
          id: 'WR-03',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'wrapper',
          title: 'Non-standalone wrapper requires Tier 1 resolution',
          detail:
              'Landing HTML classified as "${wrapper.kind.wireName}"$hint; '
              'skipped root Flutter cache probes to avoid false F-02/F-05 '
              'failures.',
          remediation:
              'Escalate to Tier 1 Chrome CDP to resolve the active Flutter '
              'URL.',
        ),
      );
    }
  }

  static void _recordIframeFinding(
    IframeEmbedInfo iframe,
    List<AuditFinding> findings,
  ) {
    if (!iframe.isInert && !iframe.isEager) return;
    final notes = <String>[
      if (iframe.isInert) 'marked inert',
      if (iframe.isEager) 'eagerly loaded (missing loading="lazy")',
    ];
    findings.add(
      AuditFinding(
        id: 'WR-01',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'wrapper',
        title: 'Eager or inert iframe embed in landing HTML',
        detail: 'Iframe "${iframe.src}" is ${notes.join(' and ')}.',
        remediation:
            'Add loading="lazy" or defer mounting hidden/inert iframes until '
            'interaction to avoid upfront download and memory cost.',
      ),
    );
  }

  Future<CheckReport> _runUrlChecker(
    Uri baseUri,
    Map<Uri, FetchedResponse> cache,
  ) {
    final client = _fetcher.asHttpClient(cache: cache);
    return UrlChecker(
      baseUri.toString(),
      client: client,
      requireWasm: requireWasm,
    ).analyze();
  }

  void _translateUrlCheckFindings({
    required CheckReport checkReport,
    required bool usesContentHash,
    required List<PayloadSizeEntry> payloadSizes,
    required List<AuditFinding> findings,
  }) {
    if (!usesContentHash) {
      findings.add(_buildUnhashedAdvisory());
    }
    final compressedPaths = _compressedArtifactPaths(payloadSizes);
    final collected = _collectCacheFindings(
      checkFindings: checkReport.findings,
      usesContentHash: usesContentHash,
      compressedPaths: compressedPaths,
      findings: findings,
    );
    _appendGroupedCacheFindings(collected.grouped, findings);
    if (collected.okCount > 0 && !checkReport.hasFailures) {
      findings.add(
        AuditFinding(
          id: 'CH-OK',
          severity: FindingSeverity.ok,
          owner: FindingOwner.app,
          category: 'caching',
          title: 'HTTP caching checks passed',
          detail:
              '${collected.okCount} caching/MIME/compression probes passed.',
        ),
      );
    }
  }

  AuditFinding _buildUnhashedAdvisory() => AuditFinding(
    id: 'CH-01',
    severity: strictContentHash ? FindingSeverity.fail : FindingSeverity.info,
    owner: FindingOwner.app,
    category: 'caching',
    title: 'Build does not use --web-content-hash',
    detail:
        'Entrypoints use unhashed filenames without precache_manifest.json.',
    remediation:
        'Build with "flutter build web --wasm --web-content-hash" for '
        'immutable 1-year asset caching.',
  );

  static Set<String> _compressedArtifactPaths(
    List<PayloadSizeEntry> payloadSizes,
  ) => <String>{
    for (final entry in payloadSizes)
      if (_hasCompressedEncoding(entry.brotliEncoding)) entry.path,
  };

  ({Map<(String, FindingSeverity), List<CheckFinding>> grouped, int okCount})
  _collectCacheFindings({
    required List<CheckFinding> checkFindings,
    required bool usesContentHash,
    required Set<String> compressedPaths,
    required List<AuditFinding> findings,
  }) {
    final grouped = <(String, FindingSeverity), List<CheckFinding>>{};
    var okCount = 0;
    for (final f in checkFindings) {
      if (f.severity == Severity.ok) {
        okCount++;
        if (f.ruleId == 'W-01') {
          findings.add(_toAuditFinding(f, FindingSeverity.ok));
        }
        continue;
      }
      if (f.ruleId == 'C-01' && compressedPaths.contains(f.path)) continue;
      final sev = _resolveCacheFindingSeverity(
        f,
        usesContentHash: usesContentHash,
      );
      grouped.putIfAbsent((f.ruleId, sev), () => <CheckFinding>[]).add(f);
    }
    return (grouped: grouped, okCount: okCount);
  }

  static void _appendGroupedCacheFindings(
    Map<(String, FindingSeverity), List<CheckFinding>> grouped,
    List<AuditFinding> findings,
  ) {
    for (final entry in grouped.entries) {
      final (ruleId, severity) = entry.key;
      final group = entry.value;
      if (group.length == 1) {
        findings.add(_toAuditFinding(group.first, severity));
        continue;
      }
      final paths = group.map((CheckFinding f) => f.path).toSet().toList();
      findings.add(
        AuditFinding(
          id: ruleId,
          severity: severity,
          owner: FindingOwner.app,
          category: 'caching',
          title: '$ruleId (${paths.length} paths)',
          detail: '${paths.join(', ')}: ${group.first.message}',
        ),
      );
    }
  }

  FindingSeverity _resolveCacheFindingSeverity(
    CheckFinding finding, {
    required bool usesContentHash,
  }) {
    if (finding.severity == Severity.warn) return FindingSeverity.warn;
    if (usesContentHash || strictContentHash) return FindingSeverity.fail;
    final isImmutablePoison = finding.message.toLowerCase().contains(
      'immutable',
    );
    if (isImmutablePoison) return FindingSeverity.fail;
    const advisoryWhenUnhashed = <String>{'F-03', 'F-06', 'F-07'};
    return advisoryWhenUnhashed.contains(finding.ruleId)
        ? FindingSeverity.warn
        : FindingSeverity.fail;
  }

  static AuditFinding _toAuditFinding(
    CheckFinding finding,
    FindingSeverity severity,
  ) => AuditFinding(
    id: finding.ruleId,
    severity: severity,
    owner: FindingOwner.app,
    category: 'caching',
    title: '${finding.ruleId} (${finding.path})',
    detail: finding.message,
  );

  static void _recordBuildAndHeaderFindings(
    BuildConfigSummary config,
    SecurityHeadersSummary headers,
    List<AuditFinding> findings,
  ) {
    if (config.hasDart2Wasm && config.renderers.contains('skwasm')) {
      _recordSkwasmThreadingFinding(config, headers, findings);
    }

    if (config.useLocalCanvasKit == false) {
      findings.add(
        const AuditFinding(
          id: 'CK-01',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'build',
          title: 'External CDN CanvasKit/Skwasm runtime',
          detail:
              'useLocalCanvasKit is false; runtime binaries load from a '
              'third-party CDN.',
          remediation:
              'Self-host CanvasKit/Skwasm when using strict COEP or avoiding '
              'cross-origin connection setup.',
        ),
      );
    }
  }

  static void _recordSkwasmThreadingFinding(
    BuildConfigSummary config,
    SecurityHeadersSummary headers,
    List<AuditFinding> findings,
  ) {
    if (config.forceSingleThreadedSkwasm) {
      findings.add(
        const AuditFinding(
          id: 'HD-02',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'headers',
          title: 'Skwasm forced to single-threaded mode',
          detail:
              'forceSingleThreadedSkwasm is enabled; Skwasm runs on the main '
              'thread without SharedArrayBuffer.',
        ),
      );
      return;
    }
    if (headers.crossOriginIsolated) return;
    findings.add(
      AuditFinding(
        id: 'HD-01',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'headers',
        title: 'Missing COOP/COEP headers for multi-threaded Skwasm',
        detail:
            'COOP="${headers.coop ?? 'missing'}", '
            'COEP="${headers.coep ?? 'missing'}". Skwasm falls back to '
            'single-threaded rendering.',
        remediation:
            'Serve "Cross-Origin-Opener-Policy: same-origin" and '
            '"Cross-Origin-Embedder-Policy: credentialless" (or '
            '"require-corp") to unlock multi-threaded Skwasm.',
      ),
    );
  }

  static bool _hasCompressedEncoding(String? encoding) {
    if (encoding == null) return false;
    final lower = encoding.toLowerCase();
    return lower.contains('br') ||
        lower.contains('gzip') ||
        lower.contains('zstd');
  }

  Future<FetchedResponse?> _loadOptionalArtifact({
    required Uri baseUri,
    required String? relPath,
    required Map<Uri, FetchedResponse> cache,
  }) async {
    if (relPath == null || relPath.isEmpty) return null;
    final uri = baseUri.resolve(relPath);
    final cached = cache[uri];
    if (cached != null) return cached;
    try {
      final fetched = await _fetcher.fetchDecoded(uri);
      cache[uri] = fetched;
      return fetched.statusCode == 200 ? fetched : null;
    } on Exception {
      return null;
    }
  }

  Future<List<PayloadSizeEntry>> _measurePayloadSizes({
    required Uri baseUri,
    required ParsedBuildConfig parsed,
    required FetchedResponse? wasmResp,
    required FetchedResponse? mjsResp,
    required FetchedResponse? jsResp,
    required List<AuditFinding> findings,
  }) async {
    final entries = <PayloadSizeEntry>[];

    final wasmEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.mainWasmPath,
      kind: 'wasm',
      fetched: wasmResp,
    );
    if (wasmEntry != null) {
      entries.add(wasmEntry);
      _recordWasmSizeFindings(wasmEntry, parsed.summary, findings);
    }

    final mjsEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.jsSupportRuntimePath,
      kind: 'mjs',
      fetched: mjsResp,
    );
    if (mjsEntry != null) entries.add(mjsEntry);

    final jsEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.mainJsPath,
      kind: 'js',
      fetched: jsResp,
    );
    if (jsEntry != null) entries.add(jsEntry);

    for (final runtime in const <String>[
      'canvaskit/skwasm.wasm',
      'canvaskit/canvaskit.wasm',
    ]) {
      final runtimeEntry = await _measureSelfHostedRuntime(
        baseUri,
        runtime,
        findings,
      );
      if (runtimeEntry != null) entries.add(runtimeEntry);
    }

    return entries;
  }

  Future<PayloadSizeEntry?> _measureArtifact({
    required Uri baseUri,
    required String? relPath,
    required String kind,
    required FetchedResponse? fetched,
  }) async {
    if (relPath == null || fetched == null || fetched.statusCode != 200) {
      return null;
    }
    WireSizeMeasurement? brotli;
    try {
      brotli = await _fetcher.measureBrotliWireBytes(baseUri.resolve(relPath));
    } on Exception {
      brotli = null;
    }
    final hasBr =
        brotli?.statusCode == 200 &&
        _hasCompressedEncoding(brotli?.contentEncoding);
    return PayloadSizeEntry(
      path: relPath,
      kind: kind,
      decodedBytes: fetched.bodyBytes.length,
      gzipWireBytes: _hasCompressedEncoding(fetched.contentEncoding)
          ? fetched.wireBytes
          : null,
      brotliWireBytes: hasBr ? brotli!.wireBytes : null,
      brotliEncoding: hasBr ? brotli!.contentEncoding : null,
    );
  }

  Future<PayloadSizeEntry?> _measureSelfHostedRuntime(
    Uri baseUri,
    String relPath,
    List<AuditFinding> findings,
  ) async {
    final uri = baseUri.resolve(relPath);
    try {
      final headResp = await _fetcher.head(uri);
      if (headResp.statusCode != 200 ||
          _isHtmlContentType(headResp.contentType)) {
        return null;
      }
      final brotli = await _fetcher.measureBrotliWireBytes(uri);
      return _buildRuntimeSizeEntry(relPath, headResp, brotli, findings);
    } on Exception {
      return null;
    }
  }

  static PayloadSizeEntry _buildRuntimeSizeEntry(
    String relPath,
    HeadResponse headResp,
    WireSizeMeasurement brotli,
    List<AuditFinding> findings,
  ) {
    final headIsIdentity = !_hasCompressedEncoding(headResp.contentEncoding);
    final brotliOk = brotli.statusCode == 200;
    final brotliCompressed =
        brotliOk && _hasCompressedEncoding(brotli.contentEncoding);
    final decodedBytes = headIsIdentity
        ? (headResp.contentLengthHeader ??
              (brotliOk && !brotliCompressed ? brotli.wireBytes : null))
        : (brotliOk && !brotliCompressed ? brotli.wireBytes : null);

    if (brotliOk && !brotliCompressed && brotli.wireBytes > 1024) {
      findings.add(
        AuditFinding(
          id: 'SZ-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'size',
          title: 'Uncompressed self-hosted engine Wasm ($relPath)',
          detail:
              '$relPath (${brotli.wireBytes} bytes) served without Brotli or '
              'Gzip Content-Encoding.',
          remediation:
              'Enable Brotli/Gzip compression for application/wasm responses '
              'on the CDN or origin.',
          impactBytes: brotli.wireBytes,
        ),
      );
    }

    return PayloadSizeEntry(
      path: relPath,
      kind: 'engine_wasm',
      decodedBytes: decodedBytes,
      brotliWireBytes: brotliCompressed ? brotli.wireBytes : null,
      brotliEncoding: brotliCompressed ? brotli.contentEncoding : null,
    );
  }

  static void _recordWasmSizeFindings(
    PayloadSizeEntry wasmEntry,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final brotli = wasmEntry.brotliWireBytes;
    if (brotli != null && brotli > _largeWasmBrotliBytes) {
      final mib = (brotli / (1024 * 1024)).toStringAsFixed(2);
      findings.add(
        AuditFinding(
          id: 'SZ-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'size',
          title: 'Large main Wasm payload ($mib MiB Brotli)',
          detail:
              '${wasmEntry.path} transfers $brotli bytes over Brotli '
              '(${wasmEntry.decodedBytes ?? 0} bytes decoded)'
              '${config.deferredWasmSplitDetected ? '' : ' with no deferred '
                        '.part.wasm splits detected'}.',
          remediation:
              'Profile with Dart DevTools App Size and split heavy routes or '
              'data tables via deferred imports.',
          impactBytes: brotli,
        ),
      );
    }
  }

  static WasmInspectionResult? _inspectWasm(
    Uint8List? wasmBytes,
    List<AuditFinding> findings,
  ) {
    if (wasmBytes == null || wasmBytes.isEmpty) return null;
    final result = WasmInspector.inspect(wasmBytes);
    if (!result.valid) {
      findings.add(
        AuditFinding(
          id: 'WI-00',
          severity: FindingSeverity.fail,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Invalid WebAssembly binary',
          detail:
              result.error ?? 'main Wasm artifact failed binary validation.',
          remediation:
              'Ensure the host serves the raw compiled .wasm binary rather '
              'than an HTML fallback or corrupted response.',
        ),
      );
      return result;
    }

    _recordWasmFeatureFindings(result, findings);
    _recordWasmBloatFindings(result.stringBloat, findings);
    return result;
  }

  static void _recordWasmFeatureFindings(
    WasmInspectionResult result,
    List<AuditFinding> findings,
  ) {
    if (result.unstrippedNameSectionBytes > 0) {
      findings.add(
        AuditFinding(
          id: 'WI-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Unstripped Wasm Custom(name) debug section',
          detail:
              'Custom(name) section adds ${result.unstrippedNameSectionBytes} '
              'bytes to the production Wasm binary.',
          remediation:
              'Remove --no-strip-wasm from production builds so wasm-opt '
              'strips debug symbol names.',
          impactBytes: result.unstrippedNameSectionBytes,
        ),
      );
    }
    if (!result.usesJsStringBuiltins) {
      findings.add(
        const AuditFinding(
          id: 'WI-02',
          severity: FindingSeverity.info,
          owner: FindingOwner.platform,
          category: 'wasm',
          title: 'wasm:js-string builtins not detected',
          detail:
              'Binary does not import wasm:js-string builtins; string interop '
              'falls back to JS trampoline calls on older toolchains.',
        ),
      );
    }
    if (result.usesJsTagExceptionHandling) {
      findings.add(
        const AuditFinding(
          id: 'WI-03',
          severity: FindingSeverity.info,
          owner: FindingOwner.platform,
          category: 'wasm',
          title: 'Wasm JS Tag exception handling active',
          detail:
              'Binary imports a WebAssembly Tag (0x04) for JS exception '
              'handling interop.',
        ),
      );
    }
  }

  static void _recordWasmBloatFindings(
    WasmStringBloatSummary bloat,
    List<AuditFinding> findings,
  ) {
    if (bloat.embeddedTtfCount > 0) {
      findings.add(
        AuditFinding(
          id: 'WI-04',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Base64-embedded TTF/OTF font(s) inside Wasm',
          detail:
              'Detected ${bloat.embeddedTtfCount} embedded font blob(s) inside '
              'Wasm (${bloat.base64BlobBytes} base64 bytes across '
              '${bloat.base64BlobCount} blob(s)).',
          remediation:
              'Move embedded fonts out of Dart source into pubspec assets so '
              'they load lazily instead of bloating main.dart.wasm.',
          impactBytes: bloat.base64BlobBytes,
        ),
      );
    } else if (bloat.base64BlobCount > 0) {
      findings.add(
        AuditFinding(
          id: 'WI-05',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Large base64 blob(s) embedded inside Wasm',
          detail:
              'Found ${bloat.base64BlobCount} base64 string(s) totaling '
              '${bloat.base64BlobBytes} bytes.',
          remediation:
              'Move large inline base64 assets into static files under '
              'assets/.',
          impactBytes: bloat.base64BlobBytes,
        ),
      );
    }

    if (bloat.svgPathCount > 0 && bloat.svgPathBytes >= _svgInfoBytes) {
      findings.add(
        AuditFinding(
          id: 'WI-06',
          severity: bloat.svgPathBytes >= _svgWarnBytes
              ? FindingSeverity.warn
              : FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Inline SVG path data inside Wasm',
          detail:
              'Found ${bloat.svgPathCount} SVG path string(s) totaling '
              '${bloat.svgPathBytes} bytes.',
          remediation:
              'Precompile large SVGs with vector_graphics_compiler into binary '
              'assets.',
          impactBytes: bloat.svgPathBytes,
        ),
      );
    }

    if (bloat.grammarClusterCount > 0) {
      findings.add(
        AuditFinding(
          id: 'WI-07',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Eager syntax-highlighter or grammar cluster in Wasm',
          detail:
              'Detected ${bloat.grammarClusterCount} grammar/highlighter '
              'cluster(s) eagerly linked into the main Wasm module.',
          remediation:
              'Load only required language grammars or defer highlighter '
              'registration until needed.',
        ),
      );
    }

    if (bloat.importedStringBytes >= _largeImportedStringsBytes) {
      findings.add(
        AuditFinding(
          id: 'WI-08',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Large importedStringConstants footprint',
          detail:
              '${bloat.importedStringCount} imported string constants total '
              '${bloat.importedStringBytes} bytes.',
          remediation:
              'Externalize static JSON, localization tables, or embedded text '
              'bundles into fetched assets.',
          impactBytes: bloat.importedStringBytes,
        ),
      );
    }
  }

  Future<FontAuditSummary?> _auditFonts({
    required Uri baseUri,
    required String fontManifestPath,
    required Map<Uri, FetchedResponse> cache,
    required int embeddedTtfCount,
    required List<AuditFinding> findings,
  }) async {
    final resp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: fontManifestPath,
      cache: cache,
    );
    if (resp == null || _isHtmlContentType(resp.headers['content-type'])) {
      return null;
    }

    final parsed = _parseFontManifest(resp.body);
    if (parsed == null) return null;

    var probed = 0;
    var totalBrotli = 0;
    for (final asset in parsed.assets.take(_maxProbedFonts)) {
      final bytes = await _measureFontAssetBytes(baseUri, asset);
      if (bytes != null) {
        probed++;
        totalBrotli += bytes;
      }
    }

    final summary = FontAuditSummary(
      manifestPath: fontManifestPath,
      familyCount: parsed.familyCount,
      fontAssetCount: parsed.assets.length,
      probedFontCount: probed,
      totalBrotliBytes: totalBrotli,
      embeddedTtfCount: embeddedTtfCount,
      sampleAssets: parsed.assets.take(6).toList(),
    );

    if (parsed.assets.length > 6 || totalBrotli > _largeFontTotalBytes) {
      findings.add(
        AuditFinding(
          id: 'FN-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'fonts',
          title: 'Heavy eager FontManifest.json footprint',
          detail:
              '${parsed.familyCount} families / ${parsed.assets.length} font '
              'assets ($totalBrotli Brotli bytes across $probed probed'
              '${embeddedTtfCount > 0 ? '; plus $embeddedTtfCount embedded '
                        'TTF/OTF in Wasm' : ''}).',
          remediation:
              'Subset fonts (pyftsubset / Material tree-shaking) and prune '
              'unused weights from pubspec.yaml.',
          impactBytes: totalBrotli > 0 ? totalBrotli : null,
        ),
      );
    }
    return summary;
  }

  static ({int familyCount, List<String> assets})? _parseFontManifest(
    String body,
  ) {
    final Object? decoded;
    try {
      decoded = jsonDecode(body);
    } on FormatException {
      return null;
    }
    if (decoded is! List<Object?>) return null;

    final assets = <String>{};
    var families = 0;
    for (final item in decoded.whereType<Map<String, Object?>>()) {
      families++;
      _collectFamilyAssets(item['fonts'], assets);
    }
    return (familyCount: families, assets: assets.toList());
  }

  static void _collectFamilyAssets(Object? rawFonts, Set<String> into) {
    if (rawFonts is! List<Object?>) return;
    for (final font in rawFonts.whereType<Map<String, Object?>>()) {
      final asset = font['asset'];
      if (asset is String && asset.trim().isNotEmpty) {
        into.add(asset.trim());
      }
    }
  }

  Future<int?> _measureFontAssetBytes(Uri baseUri, String assetPath) async {
    final candidates = <String>[
      'assets/$assetPath',
      if (!assetPath.startsWith('assets/')) assetPath,
    ];
    for (final rel in candidates) {
      try {
        final measurement = await _fetcher.measureBrotliWireBytes(
          baseUri.resolve(rel),
        );
        if (measurement.statusCode == 200 &&
            !_isHtmlContentType(measurement.contentType)) {
          return measurement.wireBytes;
        }
      } on Exception {
        // Try fallback path or skip on network error.
      }
    }
    return null;
  }

  Future<List<SourceMapProbe>> _probeSourceMaps({
    required Uri baseUri,
    required ParsedBuildConfig parsed,
    required WasmInspectionResult? wasmInspection,
    required FetchedResponse? mjsResp,
    required FetchedResponse? jsResp,
    required List<AuditFinding> findings,
  }) async {
    final candidates = <(String artifactPath, String rawUrl)>[];
    final wasmMap = wasmInspection?.sourceMappingUrl;
    if (wasmMap != null && parsed.mainWasmPath != null) {
      candidates.add((parsed.mainWasmPath!, wasmMap));
    }
    _addJsSourceMapCandidate(parsed.jsSupportRuntimePath, mjsResp, candidates);
    _addJsSourceMapCandidate(parsed.mainJsPath, jsResp, candidates);

    final probes = <SourceMapProbe>[];
    for (final (artifactPath, rawUrl) in candidates) {
      if (rawUrl.startsWith('data:')) continue;
      final probe = await _headSourceMap(baseUri, artifactPath, rawUrl);
      probes.add(probe);
      if (probe.reachable) {
        final sizeNote = probe.contentLengthBytes != null
            ? ' (${probe.contentLengthBytes} bytes)'
            : '';
        findings.add(
          AuditFinding(
            id: 'SM-01',
            severity: FindingSeverity.warn,
            owner: FindingOwner.app,
            category: 'sourcemaps',
            title: 'Publicly reachable source map for $artifactPath',
            detail:
                'HEAD ${probe.resolvedUrl} returned HTTP '
                '${probe.statusCode}$sizeNote.',
            remediation:
                'Remove .map files from public hosting or restrict access to '
                'internal symbolication tooling.',
            impactBytes: probe.contentLengthBytes,
          ),
        );
      }
    }
    return probes;
  }

  static void _addJsSourceMapCandidate(
    String? relPath,
    FetchedResponse? resp,
    List<(String, String)> into,
  ) {
    if (relPath == null || resp == null || resp.statusCode != 200) return;
    final body = resp.body;
    final tailStart = body.length > 2048 ? body.length - 2048 : 0;
    final tail = body.substring(tailStart);
    final matches = _jsSourceMapComment.allMatches(tail).toList();
    if (matches.isEmpty) return;
    final url = matches.last.group(1)?.trim();
    if (url != null && url.isNotEmpty) {
      into.add((relPath, url));
    }
  }

  Future<SourceMapProbe> _headSourceMap(
    Uri baseUri,
    String artifactPath,
    String rawSourceMapUrl,
  ) async {
    final artifactUri = baseUri.resolve(artifactPath);
    final resolvedUri = artifactUri.resolve(rawSourceMapUrl);
    try {
      final headResp = await _fetcher.head(resolvedUri);
      final reachable =
          headResp.statusCode == 200 &&
          !_isHtmlContentType(headResp.contentType);
      return SourceMapProbe(
        artifactPath: artifactPath,
        sourceMappingUrl: rawSourceMapUrl,
        resolvedUrl: resolvedUri.toString(),
        reachable: reachable,
        statusCode: headResp.statusCode,
        contentLengthBytes: headResp.contentLengthHeader,
      );
    } on Exception {
      return SourceMapProbe(
        artifactPath: artifactPath,
        sourceMappingUrl: rawSourceMapUrl,
        resolvedUrl: resolvedUri.toString(),
        reachable: false,
      );
    }
  }

  static bool _isHtmlContentType(String? contentType) {
    if (contentType == null) return false;
    final lower = contentType.toLowerCase();
    return lower.contains('text/html') ||
        lower.contains('application/xhtml+xml');
  }
}
