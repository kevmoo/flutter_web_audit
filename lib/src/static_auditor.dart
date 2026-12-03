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
  static final RegExp _htmlCommentPattern = RegExp(r'<!--[\s\S]*?-->');
  static final RegExp _htmlOpenTag = RegExp(
    r'<html\b[^>]*>',
    caseSensitive: false,
  );
  static final RegExp _htmlLangAttr = RegExp(
    r'''(?:^|\s)lang\s*=\s*(?:["'][A-Za-z]{2,}[^"']*["']|[A-Za-z]{2,}(?=[\s/>]))''',
    caseSensitive: false,
  );
  static final RegExp _viewportMetaTag = RegExp(
    r'''<meta\b[^>]*\bname\s*=\s*["']?viewport["']?[^>]*>''',
    caseSensitive: false,
  );
  static final RegExp _viewportZoomBlocked = RegExp(
    r'user-scalable\s*=\s*(?:no|0)\b|maximum-scale\s*=\s*1(?:\.0+)?\b',
    caseSensitive: false,
  );
  static final RegExp _gstaticPreconnect = RegExp(
    r'''<link\b[^>]*\brel\s*=\s*(?:["'][^"']*(?:preconnect|dns-prefetch)[^"']*["']|(?:preconnect|dns-prefetch)\b)[^>]*gstatic\.com|<link\b[^>]*gstatic\.com[^>]*\brel\s*=\s*(?:["'][^"']*(?:preconnect|dns-prefetch)|(?:preconnect|dns-prefetch)\b)''',
    caseSensitive: false,
  );
  static final RegExp _defaultFlutterDescription = RegExp(
    r'''content\s*=\s*["']A new Flutter project\.["']''',
    caseSensitive: false,
  );
  static final RegExp _localPathLeakPattern = RegExp(
    r'(?:file://)?(?:/Users/|/home/|[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2})',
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
        detectHostPlatform(landingResp.headers, uri: landingResp.finalUri),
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
      detectedPlatform: checkReport.detectedPlatform,
      findings: findings,
    );

    _translateUrlCheckFindings(
      checkReport: checkReport,
      usesContentHash: usesContentHash,
      payloadSizes: payloadSizes,
      findings: findings,
    );
    _recordBuildAndHeaderFindings(parsed.summary, headers, findings);
    _recordHtmlMetadataFindings(landingResp.body, parsed.summary, findings);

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
      bootstrapBody: bootstrapBody,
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
      detectHostPlatform(landingResp.headers, uri: landingResp.finalUri),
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
      findings.add(
        _buildUnhashedAdvisory(detectedPlatform: checkReport.detectedPlatform),
      );
    }
    final compressedPaths = _compressedArtifactPaths(payloadSizes);
    final collected = _collectCacheFindings(
      checkFindings: checkReport.findings,
      detectedPlatform: checkReport.detectedPlatform,
      usesContentHash: usesContentHash,
      compressedPaths: compressedPaths,
      findings: findings,
    );
    _appendGroupedCacheFindings(
      collected.grouped,
      detectedPlatform: checkReport.detectedPlatform,
      findings: findings,
    );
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

  AuditFinding _buildUnhashedAdvisory({
    HostPlatform detectedPlatform = HostPlatform.generic,
  }) {
    final isGitHubPages = detectedPlatform == HostPlatform.githubPages;
    return AuditFinding(
      id: 'CH-01',
      severity: strictContentHash ? FindingSeverity.fail : FindingSeverity.info,
      owner: FindingOwner.app,
      category: 'caching',
      title: 'Build does not use --web-content-hash',
      detail:
          'Entrypoints use unhashed filenames without precache_manifest.json.',
      remediation: isGitHubPages
          ? 'Build with "flutter build web --wasm --web-content-hash" to '
                'prevent cross-file version skew during GitHub Pages\' '
                '10-minute cache window (migrate hosting for 1-year immutable '
                'caching).'
          : 'Build with "flutter build web --wasm --web-content-hash" for '
                'immutable 1-year asset caching.',
    );
  }

  static Set<String> _compressedArtifactPaths(
    List<PayloadSizeEntry> payloadSizes,
  ) => <String>{
    for (final entry in payloadSizes)
      if (_hasCompressedEncoding(entry.brotliEncoding) ||
          entry.gzipWireBytes != null)
        entry.path,
  };

  ({Map<(String, FindingSeverity), List<CheckFinding>> grouped, int okCount})
  _collectCacheFindings({
    required List<CheckFinding> checkFindings,
    required HostPlatform detectedPlatform,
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
        detectedPlatform: detectedPlatform,
        usesContentHash: usesContentHash,
      );
      grouped.putIfAbsent((f.ruleId, sev), () => <CheckFinding>[]).add(f);
    }
    return (grouped: grouped, okCount: okCount);
  }

  static const Set<String> _hostLockedCacheRules = <String>{
    'F-01',
    'F-02',
    'F-03',
    'F-04',
    'F-07',
  };

  static bool _isGitHubPagesHostLockedCacheFinding(
    HostPlatform platform,
    CheckFinding finding,
  ) {
    if (platform != HostPlatform.githubPages) return false;
    if (!_hostLockedCacheRules.contains(finding.ruleId)) return false;
    return !finding.message.startsWith('Returned HTTP ');
  }

  static const String _githubPagesCacheRemediation =
      'GitHub Pages enforces a fixed Cache-Control: max-age=600 TTL across '
      'all files and forbids custom cache headers; migrate to Firebase '
      'Hosting, Cloudflare Pages, Netlify, or Vercel for custom Cache-Control '
      'rules.';

  static void _appendGroupedCacheFindings(
    Map<(String, FindingSeverity), List<CheckFinding>> grouped, {
    required HostPlatform detectedPlatform,
    required List<AuditFinding> findings,
  }) {
    for (final entry in grouped.entries) {
      final (ruleId, severity) = entry.key;
      final group = entry.value;
      final isHostLocked = group.every(
        (CheckFinding f) =>
            _isGitHubPagesHostLockedCacheFinding(detectedPlatform, f),
      );
      final owner = isHostLocked ? FindingOwner.platform : FindingOwner.app;
      final remediation = isHostLocked ? _githubPagesCacheRemediation : null;
      if (group.length == 1) {
        findings.add(
          _toAuditFinding(
            group.first,
            severity,
            owner: owner,
            remediation: remediation,
          ),
        );
        continue;
      }
      final paths = group.map((CheckFinding f) => f.path).toSet().toList();
      findings.add(
        AuditFinding(
          id: ruleId,
          severity: severity,
          owner: owner,
          category: 'caching',
          title: '$ruleId (${paths.length} paths)',
          detail: '${paths.join(', ')}: ${group.first.message}',
          remediation: remediation,
        ),
      );
    }
  }

  FindingSeverity _resolveCacheFindingSeverity(
    CheckFinding finding, {
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
  }) {
    if (_isGitHubPagesHostLockedCacheFinding(detectedPlatform, finding)) {
      return FindingSeverity.warn;
    }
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
    FindingSeverity severity, {
    FindingOwner owner = FindingOwner.app,
    String? remediation,
  }) => AuditFinding(
    id: finding.ruleId,
    severity: severity,
    owner: owner,
    category: 'caching',
    title: '${finding.ruleId} (${finding.path})',
    detail: finding.message,
    remediation: remediation,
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
    final isGitHubPages =
        headers.detectedPlatform == HostPlatform.githubPages.name;
    findings.add(
      AuditFinding(
        id: 'HD-01',
        severity: FindingSeverity.warn,
        owner: isGitHubPages ? FindingOwner.platform : FindingOwner.app,
        category: 'headers',
        title: 'Missing COOP/COEP headers for multi-threaded Skwasm',
        detail:
            'COOP="${headers.coop ?? 'missing'}", '
            'COEP="${headers.coep ?? 'missing'}". Skwasm falls back to '
            'single-threaded rendering'
            '${isGitHubPages ? ' (GitHub Pages forbids custom COOP/COEP '
                      'headers).' : '.'}',
        remediation: isGitHubPages
            ? 'GitHub Pages does not support custom COOP/COEP headers; host '
                  'on Cloudflare Pages, Firebase Hosting, Netlify, or Vercel '
                  'to unlock multi-threaded Skwasm.'
            : 'Serve "Cross-Origin-Opener-Policy: same-origin" and '
                  '"Cross-Origin-Embedder-Policy: credentialless" (or '
                  '"require-corp") to unlock multi-threaded Skwasm.',
      ),
    );
  }

  static void _recordHtmlMetadataFindings(
    String rawIndexHtml,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final indexHtml = rawIndexHtml.replaceAll(_htmlCommentPattern, '');
    final htmlMatch = _htmlOpenTag.firstMatch(indexHtml);
    if (htmlMatch != null && !_htmlLangAttr.hasMatch(htmlMatch.group(0)!)) {
      findings.add(
        const AuditFinding(
          id: 'A11Y-HTML-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Missing lang attribute on <html> element (WCAG 3.1.1)',
          detail:
              'Landing index.html opens <html> without a lang attribute '
              '(e.g. lang="en"), preventing screen readers from selecting the '
              'correct speech profile.',
          remediation:
              'Add lang="en" (or the app primary BCP 47 language) to '
              '<html> in web/index.html.',
        ),
      );
    }

    _recordViewportMetaFinding(indexHtml, findings);

    if (config.usesGstaticCanvasKitCdn &&
        !_gstaticPreconnect.hasMatch(indexHtml)) {
      findings.add(
        const AuditFinding(
          id: 'NET-01',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'network',
          title: 'Missing preconnect hint for gstatic.com CanvasKit/Skwasm CDN',
          detail:
              'flutter_bootstrap.js loads CanvasKit/Skwasm from '
              'https://www.gstatic.com without a matching <link '
              'rel="preconnect"> hint in index.html.',
          remediation:
              'Add <link rel="preconnect" href="https://www.gstatic.com" '
              'crossorigin> to <head> in web/index.html.',
        ),
      );
    }

    if (_defaultFlutterDescription.hasMatch(indexHtml)) {
      findings.add(
        const AuditFinding(
          id: 'META-01',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'metadata',
          title: 'Default Flutter template description in index.html',
          detail:
              'Landing HTML still contains the default template '
              'meta description "A new Flutter project.".',
          remediation:
              'Update <meta name="description"> (and web/manifest.json) with '
              'an app-specific description.',
        ),
      );
    }
  }

  static void _recordViewportMetaFinding(
    String indexHtml,
    List<AuditFinding> findings,
  ) {
    final viewportMatch = _viewportMetaTag.firstMatch(indexHtml);
    if (viewportMatch == null) {
      findings.add(
        const AuditFinding(
          id: 'A11Y-HTML-02',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Missing static <meta name="viewport"> in index.html',
          detail:
              'Without a static viewport meta tag, Flutter Web dynamically '
              'injects meta[name="viewport"][flt-viewport] with '
              'user-scalable=no, blocking pinch-zoom (WCAG 1.4.4).',
          remediation:
              'Add <meta name="viewport" content="width=device-width, '
              'initial-scale=1.0"> in web/index.html.',
        ),
      );
      return;
    }
    if (_viewportZoomBlocked.hasMatch(viewportMatch.group(0)!)) {
      findings.add(
        const AuditFinding(
          id: 'A11Y-HTML-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'a11y',
          title: 'Viewport meta disables pinch-zoom (WCAG 1.4.4)',
          detail:
              'Static <meta name="viewport"> sets user-scalable=no or '
              'maximum-scale=1, preventing low-vision zoom.',
          remediation:
              'Remove user-scalable=no and maximum-scale=1 from <meta '
              'name="viewport"> in web/index.html.',
        ),
      );
    }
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
    required HostPlatform detectedPlatform,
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

    final localRuntimes = <PayloadSizeEntry>[];
    for (final runtime in const <String>[
      'canvaskit/skwasm.wasm',
      'canvaskit/canvaskit.wasm',
    ]) {
      final runtimeEntry = await _measureSelfHostedRuntime(
        baseUri,
        runtime,
        findings,
      );
      if (runtimeEntry != null) {
        entries.add(runtimeEntry);
        localRuntimes.add(runtimeEntry);
      }
    }

    _recordUnusedLocalCanvasKitFinding(
      localRuntimes: localRuntimes,
      config: parsed.summary,
      detectedPlatform: detectedPlatform,
      findings: findings,
    );

    return entries;
  }

  static void _recordUnusedLocalCanvasKitFinding({
    required List<PayloadSizeEntry> localRuntimes,
    required BuildConfigSummary config,
    required HostPlatform detectedPlatform,
    required List<AuditFinding> findings,
  }) {
    if (localRuntimes.isEmpty || !config.usesGstaticCanvasKitCdn) return;
    final paths = localRuntimes.map((PayloadSizeEntry e) => e.path).join(', ');
    var totalDecoded = 0;
    for (final entry in localRuntimes) {
      totalDecoded += entry.decodedBytes ?? 0;
    }
    final isGzipOnlyHost =
        detectedPlatform == HostPlatform.githubPages ||
        localRuntimes.every((PayloadSizeEntry e) => e.brotliWireBytes == null);
    findings.add(
      AuditFinding(
        id: 'SZ-03',
        severity: FindingSeverity.info,
        owner: FindingOwner.app,
        category: 'size',
        title:
            'Unused local canvaskit/ artifacts deployed alongside CDN runtime',
        detail:
            'Local $paths ($totalDecoded bytes decoded on origin) exist '
            'unused because useLocalCanvasKit is not enabled and Flutter '
            'loads CanvasKit/Skwasm from gstatic.com.',
        remediation: isGzipOnlyHost
            ? 'Remove unused local canvaskit/ files from the deployed bundle '
                  '(gstatic.com already serves smaller Brotli-compressed '
                  'engine binaries).'
            : 'Remove unused local canvaskit/ files from the deployed bundle, '
                  'or set useLocalCanvasKit: true to self-host.',
        impactBytes: totalDecoded > 0 ? totalDecoded : null,
      ),
    );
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
      final wire = await _fetcher.measureWireBytes(uri);
      return _buildRuntimeSizeEntry(relPath, headResp, wire, findings);
    } on Exception {
      return null;
    }
  }

  static PayloadSizeEntry _buildRuntimeSizeEntry(
    String relPath,
    HeadResponse headResp,
    WireSizeMeasurement wire,
    List<AuditFinding> findings,
  ) {
    final headIsIdentity = !_hasCompressedEncoding(headResp.contentEncoding);
    final wireOk = wire.statusCode == 200;
    final encoding = _normalizeWireEncoding(wire.contentEncoding);
    final isCompressed = encoding != 'identity';
    final decodedBytes = _resolveDecodedRuntimeBytes(
      headResp: headResp,
      headIsIdentity: headIsIdentity,
      wire: wire,
      wireOk: wireOk,
      isCompressed: isCompressed,
    );

    if (wireOk && !isCompressed && wire.wireBytes > 1024) {
      findings.add(
        AuditFinding(
          id: 'SZ-02',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'size',
          title: 'Uncompressed self-hosted engine Wasm ($relPath)',
          detail:
              '$relPath (${wire.wireBytes} bytes) served without Brotli or '
              'Gzip Content-Encoding.',
          remediation:
              'Enable Brotli/Gzip compression for application/wasm responses '
              'on the CDN or origin.',
          impactBytes: wire.wireBytes,
        ),
      );
    }

    final isGzip = encoding == 'gzip';
    final isBrOrZstd = encoding == 'br' || encoding == 'zstd';
    return PayloadSizeEntry(
      path: relPath,
      kind: 'engine_wasm',
      decodedBytes: decodedBytes,
      gzipWireBytes: wireOk && isGzip ? wire.wireBytes : null,
      brotliWireBytes: wireOk && isBrOrZstd ? wire.wireBytes : null,
      brotliEncoding: wireOk && isBrOrZstd ? wire.contentEncoding : null,
    );
  }

  static int? _resolveDecodedRuntimeBytes({
    required HeadResponse headResp,
    required bool headIsIdentity,
    required WireSizeMeasurement wire,
    required bool wireOk,
    required bool isCompressed,
  }) {
    if (headIsIdentity && headResp.contentLengthHeader != null) {
      return headResp.contentLengthHeader;
    }
    return wireOk && !isCompressed ? wire.wireBytes : null;
  }

  static String _normalizeWireEncoding(String? encoding) {
    if (encoding == null || encoding.trim().isEmpty) return 'identity';
    final lower = encoding.toLowerCase();
    if (lower.contains('br')) return 'br';
    if (lower.contains('zstd')) return 'zstd';
    if (lower.contains('gzip')) return 'gzip';
    return 'identity';
  }

  static void _recordWasmSizeFindings(
    PayloadSizeEntry wasmEntry,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final wireBytes = wasmEntry.brotliWireBytes ?? wasmEntry.gzipWireBytes;
    final wireLabel = wasmEntry.brotliWireBytes != null ? 'Brotli' : 'Gzip';
    if (wireBytes != null && wireBytes > _largeWasmBrotliBytes) {
      final mib = (wireBytes / (1024 * 1024)).toStringAsFixed(2);
      findings.add(
        AuditFinding(
          id: 'SZ-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'size',
          title: 'Large main Wasm payload ($mib MiB $wireLabel)',
          detail:
              '${wasmEntry.path} transfers $wireBytes bytes over $wireLabel '
              '(${wasmEntry.decodedBytes ?? 0} bytes decoded)'
              '${config.deferredWasmSplitDetected ? '' : ' with no deferred '
                        '.part.wasm splits detected'}.',
          remediation:
              'Profile with Dart DevTools App Size and split heavy routes or '
              'data tables via deferred imports.',
          impactBytes: wireBytes,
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

    if (bloat.platformTableBytes > 0) {
      findings.add(
        AuditFinding(
          id: 'WI-09',
          severity: FindingSeverity.info,
          owner: FindingOwner.platform,
          category: 'wasm',
          title: 'Flutter Web engine Unicode/font-fallback tables in Wasm',
          detail:
              '${bloat.platformTableCount} Flutter Web engine lookup table(s) '
              'consume ${bloat.platformTableBytes} bytes inside '
              'importedStringConstants (${bloat.importedStringBytes} bytes '
              'total across ${bloat.importedStringCount} strings).',
          impactBytes: bloat.platformTableBytes,
        ),
      );
    }

    if (bloat.appImportedStringBytes >= _largeImportedStringsBytes) {
      findings.add(
        AuditFinding(
          id: 'WI-08',
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          category: 'wasm',
          title: 'Large app importedStringConstants footprint',
          detail:
              '${bloat.appImportedStringBytes} app string constant bytes '
              '(${bloat.importedStringCount} total imported strings, '
              'excluding ${bloat.platformTableBytes} engine table bytes).',
          remediation:
              'Externalize static JSON, localization tables, or embedded text '
              'bundles into fetched assets.',
          impactBytes: bloat.appImportedStringBytes,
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
    var totalWireBytes = 0;
    final encodings = <String>{};
    for (final asset in parsed.assets.take(_maxProbedFonts)) {
      final measured = await _measureFontAssetBytes(baseUri, asset);
      if (measured != null) {
        probed++;
        totalWireBytes += measured.wireBytes;
        encodings.add(measured.encoding);
      }
    }
    final wireEncoding = _summarizeFontEncodings(encodings);

    final summary = FontAuditSummary(
      manifestPath: fontManifestPath,
      familyCount: parsed.familyCount,
      fontAssetCount: parsed.assets.length,
      probedFontCount: probed,
      totalWireBytes: totalWireBytes,
      wireEncoding: wireEncoding,
      embeddedTtfCount: embeddedTtfCount,
      sampleAssets: parsed.assets.take(6).toList(),
    );

    if (parsed.assets.length > 6 || totalWireBytes > _largeFontTotalBytes) {
      findings.add(
        AuditFinding(
          id: 'FN-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'fonts',
          title: 'Heavy eager FontManifest.json footprint',
          detail:
              '${parsed.familyCount} families / ${parsed.assets.length} font '
              'assets ($totalWireBytes $wireEncoding wire bytes across $probed '
              'probed'
              '${embeddedTtfCount > 0 ? '; plus $embeddedTtfCount embedded '
                        'TTF/OTF in Wasm' : ''}).',
          remediation:
              'Subset fonts (pyftsubset / Material tree-shaking) and prune '
              'unused weights from pubspec.yaml.',
          impactBytes: totalWireBytes > 0 ? totalWireBytes : null,
        ),
      );
    }
    return summary;
  }

  static String _summarizeFontEncodings(Set<String> encodings) {
    if (encodings.isEmpty) return 'none';
    if (encodings.length == 1) return encodings.first;
    return 'mixed';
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

  Future<({int wireBytes, String encoding})?> _measureFontAssetBytes(
    Uri baseUri,
    String assetPath,
  ) async {
    final candidates = <String>[
      'assets/$assetPath',
      if (!assetPath.startsWith('assets/')) assetPath,
    ];
    for (final rel in candidates) {
      try {
        final measurement = await _fetcher.measureWireBytes(
          baseUri.resolve(rel),
        );
        if (measurement.statusCode == 200 &&
            !_isHtmlContentType(measurement.contentType)) {
          return (
            wireBytes: measurement.wireBytes,
            encoding: _normalizeWireEncoding(measurement.contentEncoding),
          );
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
    required String bootstrapBody,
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
    _addBodySourceMapCandidate(
      'flutter_bootstrap.js',
      bootstrapBody,
      candidates,
    );

    final probes = <SourceMapProbe>[];
    final reachableProbes = <SourceMapProbe>[];
    final seenResolved = <String>{};
    for (final (artifactPath, rawUrl) in candidates) {
      if (rawUrl.startsWith('data:')) continue;
      final resolvedUri = _tryResolveSourceMapUri(
        baseUri,
        artifactPath,
        rawUrl,
      );
      if (resolvedUri == null) continue;
      if (!seenResolved.add(resolvedUri.toString())) continue;
      final probe = await _headSourceMap(artifactPath, rawUrl, resolvedUri);
      probes.add(probe);
      if (probe.reachable) {
        reachableProbes.add(probe);
      }
    }
    _recordReachableSourceMapFindings(reachableProbes, findings);
    return probes;
  }

  static Uri? _tryResolveSourceMapUri(
    Uri baseUri,
    String artifactPath,
    String rawUrl,
  ) {
    try {
      return baseUri.resolve(artifactPath).resolve(rawUrl);
    } on FormatException {
      return null;
    }
  }

  static void _recordReachableSourceMapFindings(
    List<SourceMapProbe> reachable,
    List<AuditFinding> findings,
  ) {
    if (reachable.isEmpty) return;
    if (reachable.length == 1) {
      final probe = reachable.single;
      final sizeNote = probe.contentLengthBytes != null
          ? ' (${probe.contentLengthBytes} bytes)'
          : '';
      final leakNote = probe.leaksLocalPaths
          ? ' Leaks local workstation paths (${probe.leakedPathPrefix}...).'
          : '';
      findings.add(
        AuditFinding(
          id: 'SM-01',
          severity: FindingSeverity.warn,
          owner: FindingOwner.app,
          category: 'sourcemaps',
          title: 'Publicly reachable source map for ${probe.artifactPath}',
          detail:
              'HEAD ${probe.resolvedUrl} returned HTTP '
              '${probe.statusCode}$sizeNote.$leakNote',
          remediation:
              'Remove .map files from public hosting or restrict access to '
              'internal symbolication tooling.',
          impactBytes: probe.contentLengthBytes,
        ),
      );
      return;
    }

    var totalBytes = 0;
    for (final p in reachable) {
      totalBytes += p.contentLengthBytes ?? 0;
    }
    final summary = reachable.map(_formatSourceMapItem).join(', ');
    findings.add(
      AuditFinding(
        id: 'SM-01',
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        category: 'sourcemaps',
        title: 'Publicly reachable source maps (${reachable.length} files)',
        detail: 'Public HTTP 200 source maps: $summary.',
        remediation:
            'Remove .map files from public hosting or restrict access to '
            'internal symbolication tooling.',
        impactBytes: totalBytes > 0 ? totalBytes : null,
      ),
    );
  }

  static String _formatSourceMapItem(SourceMapProbe probe) {
    final size = probe.contentLengthBytes != null
        ? ' (${probe.contentLengthBytes} bytes)'
        : '';
    final leak = probe.leaksLocalPaths
        ? ' [leaks ${probe.leakedPathPrefix}...]'
        : '';
    return '${probe.sourceMappingUrl}$size$leak';
  }

  static void _addJsSourceMapCandidate(
    String? relPath,
    FetchedResponse? resp,
    List<(String, String)> into,
  ) {
    if (relPath == null || resp == null || resp.statusCode != 200) return;
    _addBodySourceMapCandidate(relPath, resp.body, into);
  }

  static void _addBodySourceMapCandidate(
    String relPath,
    String body,
    List<(String, String)> into,
  ) {
    if (body.isEmpty) return;
    final tailStart = body.length > 65536 ? body.length - 16384 : 0;
    final tail = body.substring(tailStart);
    final matches = _jsSourceMapComment.allMatches(tail).toList();
    if (matches.isEmpty) return;
    final url = matches.last.group(1)?.trim();
    if (url != null && url.isNotEmpty) {
      into.add((relPath, url));
    }
  }

  Future<SourceMapProbe> _headSourceMap(
    String artifactPath,
    String rawSourceMapUrl,
    Uri resolvedUri,
  ) async {
    try {
      final headResp = await _fetcher.head(resolvedUri);
      final reachable =
          headResp.statusCode == 200 &&
          !_isHtmlContentType(headResp.contentType);
      final leakedPrefix = reachable
          ? await _detectSourceMapPathLeak(resolvedUri)
          : null;
      return SourceMapProbe(
        artifactPath: artifactPath,
        sourceMappingUrl: rawSourceMapUrl,
        resolvedUrl: resolvedUri.toString(),
        reachable: reachable,
        statusCode: headResp.statusCode,
        contentLengthBytes: headResp.contentLengthHeader,
        leaksLocalPaths: leakedPrefix != null,
        leakedPathPrefix: leakedPrefix,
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

  Future<String?> _detectSourceMapPathLeak(Uri resolvedUri) async {
    try {
      final prefix = await _fetcher.fetchPrefix(resolvedUri);
      if (prefix.statusCode != 200 && prefix.statusCode != 206) return null;
      final match = _localPathLeakPattern.firstMatch(prefix.body);
      return match?.group(0);
    } on Exception {
      return null;
    }
  }

  static bool _isHtmlContentType(String? contentType) {
    if (contentType == null) return false;
    final lower = contentType.toLowerCase();
    return lower.contains('text/html') ||
        lower.contains('application/xhtml+xml');
  }
}
