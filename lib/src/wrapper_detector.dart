/// Classification of the landing HTML wrapper hosting a Flutter web app.
enum WrapperKind {
  standalone('standalone'),
  iframeEmbed('iframe_embed'),
  rocketLoader('rocket_loader'),
  jsHydratedSpa('js_hydrated_spa'),
  unknown('unknown');

  const WrapperKind(this.wireName);

  final String wireName;
}

/// Summary of an `<iframe>` embed discovered in landing HTML.
class IframeEmbedInfo {
  const IframeEmbedInfo({
    required this.src,
    required this.isInert,
    this.loading,
  });

  final String src;
  final bool isInert;
  final String? loading;

  bool get isEager => loading == null || loading!.toLowerCase() == 'eager';

  Map<String, Object?> toJson() => <String, Object?>{
    'src': src,
    'inert': isInert,
    if (loading != null) 'loading': loading,
    'eager': isEager,
  };
}

/// Result of inspecting landing HTML before running Flutter cache probes.
class WrapperDetectionResult {
  const WrapperDetectionResult({
    required this.kind,
    required this.needsTier1WrapperResolution,
    required this.hasFlutterBootstrap,
    required this.hasFlutterJs,
    required this.hasInlineBuildConfig,
    required this.hasRocketLoader,
    required this.rocketLoaderRewrittenScripts,
    required this.iframes,
    this.spaShellHint,
  });

  final WrapperKind kind;
  final bool needsTier1WrapperResolution;
  final bool hasFlutterBootstrap;
  final bool hasFlutterJs;
  final bool hasInlineBuildConfig;
  final bool hasRocketLoader;
  final int rocketLoaderRewrittenScripts;
  final List<IframeEmbedInfo> iframes;
  final String? spaShellHint;

  bool get hasStandaloneFlutterSignals =>
      hasFlutterBootstrap || hasFlutterJs || hasInlineBuildConfig;

  Map<String, Object?> toJson() => <String, Object?>{
    'kind': kind.wireName,
    'needs_tier1_wrapper_resolution': needsTier1WrapperResolution,
    'has_flutter_bootstrap': hasFlutterBootstrap,
    'has_flutter_js': hasFlutterJs,
    'has_inline_build_config': hasInlineBuildConfig,
    'has_rocket_loader': hasRocketLoader,
    if (rocketLoaderRewrittenScripts > 0)
      'rocket_loader_rewritten_scripts': rocketLoaderRewrittenScripts,
    if (iframes.isNotEmpty)
      'iframes': iframes.map((IframeEmbedInfo i) => i.toJson()).toList(),
    if (spaShellHint != null) 'spa_shell_hint': spaShellHint,
  };
}

/// Detects standalone Flutter HTML vs marketing-wrapper iframes, Cloudflare
/// Rocket Loader rewriting, and JS-hydrated SPA shells.
class WrapperDetector {
  const WrapperDetector._();

  static final RegExp _bootstrapPattern = RegExp(
    r'flutter_bootstrap\.js',
    caseSensitive: false,
  );
  static final RegExp _flutterJsPattern = RegExp(
    r'''(?:src\s*=\s*["'][^"']*flutter\.js|main\.dart(?:\.[0-9a-f]{8,64})?\.js)''',
    caseSensitive: false,
  );
  static final RegExp _buildConfigPattern = RegExp(r'_flutter\.buildConfig');
  static final RegExp _rocketLoaderScriptPattern = RegExp(
    r'rocket-loader(?:\.min)?\.js',
    caseSensitive: false,
  );
  static final RegExp _rocketLoaderTypePattern = RegExp(
    r'''<script\b[^>]*\btype\s*=\s*["'][0-9a-f]{16,}-(?:text/javascript|module)["']''',
    caseSensitive: false,
  );
  static final RegExp _iframeTagPattern = RegExp(
    r'<iframe\b([^>]*)>',
    caseSensitive: false,
  );
  static final RegExp _srcAttrPattern = RegExp(
    r'''\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))''',
    caseSensitive: false,
  );
  static final RegExp _loadingAttrPattern = RegExp(
    r'''\bloading\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))''',
    caseSensitive: false,
  );
  static final RegExp _inertAttrPattern = RegExp(
    r'(?:^|\s)inert(?:\s|=|$)',
    caseSensitive: false,
  );

  static const List<String> _ignoredIframeHosts = <String>[
    'googletagmanager.com',
    'doubleclick.net',
    'facebook.com/tr',
  ];

  static final RegExp _htmlCommentPattern = RegExp(r'<!--[\s\S]*?-->');

  static WrapperDetectionResult detect(String html) {
    final cleaned = html.replaceAll(_htmlCommentPattern, '');
    final hasBootstrap = _bootstrapPattern.hasMatch(cleaned);
    final hasFlutterJs = _flutterJsPattern.hasMatch(cleaned);
    final hasBuildConfig = _buildConfigPattern.hasMatch(cleaned);
    final rewrittenScripts = _rocketLoaderTypePattern
        .allMatches(cleaned)
        .length;
    final hasRocketLoader =
        _rocketLoaderScriptPattern.hasMatch(cleaned) || rewrittenScripts > 0;
    final iframes = _extractIframes(cleaned);
    final spaHint = _detectSpaShellHint(cleaned);
    final hasFlutter = hasBootstrap || hasFlutterJs || hasBuildConfig;

    final kind = _classifyKind(
      hasFlutter: hasFlutter,
      hasRocketLoader: hasRocketLoader,
      hasIframes: iframes.isNotEmpty,
      spaHint: spaHint,
    );

    return WrapperDetectionResult(
      kind: kind,
      needsTier1WrapperResolution: !hasFlutter,
      hasFlutterBootstrap: hasBootstrap,
      hasFlutterJs: hasFlutterJs,
      hasInlineBuildConfig: hasBuildConfig,
      hasRocketLoader: hasRocketLoader,
      rocketLoaderRewrittenScripts: rewrittenScripts,
      iframes: iframes,
      spaShellHint: spaHint,
    );
  }

  static WrapperKind _classifyKind({
    required bool hasFlutter,
    required bool hasRocketLoader,
    required bool hasIframes,
    required String? spaHint,
  }) {
    if (hasFlutter) {
      return hasRocketLoader
          ? WrapperKind.rocketLoader
          : WrapperKind.standalone;
    }
    if (hasIframes) return WrapperKind.iframeEmbed;
    if (hasRocketLoader) return WrapperKind.rocketLoader;
    if (spaHint != null) return WrapperKind.jsHydratedSpa;
    return WrapperKind.unknown;
  }

  static List<IframeEmbedInfo> _extractIframes(String html) {
    final results = <IframeEmbedInfo>[];
    for (final match in _iframeTagPattern.allMatches(html)) {
      final attrs = match.group(1) ?? '';
      final src = _extractAttr(_srcAttrPattern, attrs)?.trim();
      if (src == null || src.isEmpty || _isIgnoredIframeSrc(src)) continue;
      final loading = _extractAttr(_loadingAttrPattern, attrs)?.trim();
      results.add(
        IframeEmbedInfo(
          src: src,
          isInert: _inertAttrPattern.hasMatch(attrs),
          loading: loading,
        ),
      );
    }
    return results;
  }

  static String? _extractAttr(RegExp pattern, String attrs) {
    final match = pattern.firstMatch(attrs);
    if (match == null) return null;
    return match.group(1) ?? match.group(2) ?? match.group(3);
  }

  static bool _isIgnoredIframeSrc(String src) {
    final lower = src.toLowerCase();
    if (lower.startsWith('about:') || lower.startsWith('javascript:')) {
      return true;
    }
    return _ignoredIframeHosts.any(lower.contains);
  }

  static String? _detectSpaShellHint(String html) {
    if (html.contains('__NEXT_DATA__') || html.contains('/_next/static/')) {
      return 'Next.js';
    }
    if (html.contains('__NUXT__') || html.contains('/_nuxt/')) {
      return 'Nuxt';
    }
    if (RegExp(
      r'''<div\b[^>]*\bid\s*=\s*["'](?:root|app|__next)["'][^>]*>\s*</div>''',
      caseSensitive: false,
    ).hasMatch(html)) {
      return 'JS-hydrated SPA mount point';
    }
    if (RegExp(r'<app-root\b', caseSensitive: false).hasMatch(html)) {
      return 'Angular';
    }
    return null;
  }
}
