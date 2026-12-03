part of 'cdp_probe.dart';

/// Classifies Tier 1 probe observations into owner-attributed findings.
List<AuditFinding> classifyProbeFindings({
  required bool flutterReady,
  required String? detectedIframeUrl,
  required bool followedIframe,
  required RuntimeFingerprint runtime,
  required ColdBootMetrics coldBoot,
  WarmReloadMetrics? warmReload,
  required A11yProbeSummary a11y,
  bool a11yFocusRequested = false,
  String? finalUrl,
  String? landingServerHeader,
}) {
  final findings = <AuditFinding>[];
  final isGitHubPages = _isGitHubPagesTarget(
    finalUrl: finalUrl,
    serverHeader: landingServerHeader,
  );
  _addWrapperFindings(detectedIframeUrl, followedIframe, findings);
  _addBootFindings(
    flutterReady: flutterReady,
    detectedIframeUrl: detectedIframeUrl,
    followedIframe: followedIframe,
    runtime: runtime,
    coldBoot: coldBoot,
    findings: findings,
  );
  _addRuntimeAndNetworkFindings(
    runtime,
    coldBoot,
    findings,
    isGitHubPages: isGitHubPages,
  );
  if (warmReload != null) {
    _addWarmReloadFindings(warmReload, findings);
  }
  _addA11yTreeFindings(a11y, findings);
  _addImeAndKeyboardFindings(a11y, findings);
  _addA11yFocusFindings(
    a11y,
    a11yFocusRequested: a11yFocusRequested,
    findings: findings,
  );
  return findings;
}

bool _isGitHubPagesTarget({String? finalUrl, String? serverHeader}) {
  final headers = <String, String>{'server': ?serverHeader};
  final uri = finalUrl != null ? Uri.tryParse(finalUrl) : null;
  return detectHostPlatform(headers, uri: uri) == HostPlatform.githubPages;
}

void _addWrapperFindings(
  String? detectedIframeUrl,
  bool followedIframe,
  List<AuditFinding> findings,
) {
  if (detectedIframeUrl == null) return;
  findings.add(
    AuditFinding(
      id: FindingId.probeWrapperResolved,
      severity: FindingSeverity.info,
      owner: FindingOwner.app,
      title: followedIframe
          ? 'Resolved and probed embedded Flutter iframe'
          : 'Embedded iframe detected without top-level Flutter view',
      detail: followedIframe
          ? 'Top-level page lacked <flutter-view>; automatically followed '
                'same-origin iframe $detectedIframeUrl.'
          : 'Top-level page lacked <flutter-view>; detected mounted iframe '
                '$detectedIframeUrl.',
      remediation: followedIframe
          ? null
          : 'Run flutter_web_audit directly against $detectedIframeUrl to '
                'audit the embedded application.',
    ),
  );
}

void _addBootFindings({
  required bool flutterReady,
  required String? detectedIframeUrl,
  required bool followedIframe,
  required RuntimeFingerprint runtime,
  required ColdBootMetrics coldBoot,
  required List<AuditFinding> findings,
}) {
  if (!flutterReady && (detectedIframeUrl == null || followedIframe)) {
    findings.add(
      const AuditFinding(
        id: FindingId.probeFlutterBootTimeout,
        severity: FindingSeverity.fail,
        owner: FindingOwner.app,
        title: 'Flutter view did not mount before timeout',
        detail:
            'Neither <flutter-view>, <flt-glass-pane>, '
            '<flt-semantics-placeholder>, nor <canvas> appeared within the '
            'probe timeout.',
        remediation:
            'Check browser console errors, network failures, and bootstrap '
            'scripts on the target URL.',
      ),
    );
  }

  _addLongTaskOrSoftwareFinding(runtime, coldBoot, findings);

  if (coldBoot.consoleErrorCount > 0) {
    findings.add(
      AuditFinding(
        id: FindingId.probeConsoleErrors,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Console errors during cold boot',
        detail:
            '${coldBoot.consoleErrorCount} console/uncaught error(s) '
            'observed (first: ${coldBoot.consoleErrors.first}).',
        remediation:
            'Inspect runtime console exceptions and missing resources.',
      ),
    );
  }

  if (coldBoot.failedRequestCount > 0) {
    findings.add(
      AuditFinding(
        id: FindingId.probeFailedRequests,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Failed network requests during cold boot',
        detail:
            '${coldBoot.failedRequestCount} network request(s) failed '
            'during initial page load.',
        remediation:
            'Fix missing assets, CORS errors, or broken subresource URLs.',
      ),
    );
  }
}

void _addLongTaskOrSoftwareFinding(
  RuntimeFingerprint runtime,
  ColdBootMetrics coldBoot,
  List<AuditFinding> findings,
) {
  if (runtime.isSoftwareRenderer) {
    final taskNote = coldBoot.longTaskCount > 0
        ? ' Suppressed ${coldBoot.longTaskCount} long task(s) '
              '(max ${coldBoot.maxLongTaskMs}ms, '
              'total ${coldBoot.totalLongTaskMs}ms).'
        : '';
    findings.add(
      AuditFinding(
        id: FindingId.probeSoftwareWebGl,
        severity: FindingSeverity.info,
        owner: FindingOwner.platform,
        title: 'Software WebGL renderer active; long-task warnings suppressed',
        detail:
            'WebGL2 renderer "${runtime.webglRenderer}" is a software '
            'rasterizer; headless stalls are not blamed on the '
            'application.$taskNote',
      ),
    );
    return;
  }

  if (coldBoot.longTaskCount == 0) return;
  final severe =
      coldBoot.maxLongTaskMs >= 200 || coldBoot.totalLongTaskMs >= 500;
  findings.add(
    AuditFinding(
      id: FindingId.probeMainThreadLongTasks,
      severity: severe ? FindingSeverity.warn : FindingSeverity.info,
      owner: FindingOwner.app,
      title: 'Main-thread long tasks (>50ms) during cold boot',
      detail:
          'Observed ${coldBoot.longTaskCount} long task(s) totaling '
          '${coldBoot.totalLongTaskMs}ms (max ${coldBoot.maxLongTaskMs}ms).',
      remediation:
          'Defer heavy initialization, asset parsing, or synchronous layout '
          'work past the first rendered frame.',
    ),
  );
}

void _addRuntimeAndNetworkFindings(
  RuntimeFingerprint runtime,
  ColdBootMetrics coldBoot,
  List<AuditFinding> findings, {
  bool isGitHubPages = false,
}) {
  if (runtime.renderer == 'skwasm' && !runtime.crossOriginIsolated) {
    findings.add(
      AuditFinding(
        id: FindingId.probeSkwasmSingleThreaded,
        severity: FindingSeverity.warn,
        owner: isGitHubPages ? FindingOwner.platform : FindingOwner.app,
        title: 'Skwasm running single-threaded (not crossOriginIsolated)',
        detail:
            'window.crossOriginIsolated is false; Skwasm cannot spawn '
            'SharedArrayBuffer render workers'
            '${isGitHubPages ? ' (GitHub Pages forbids custom COOP/COEP '
                      'headers).' : '.'}',
        remediation: isGitHubPages
            ? 'GitHub Pages does not support custom COOP/COEP headers; host '
                  'on Cloudflare Pages, Firebase Hosting, Netlify, or Vercel '
                  'to unlock multi-threaded Skwasm.'
            : 'Serve Cross-Origin-Opener-Policy: same-origin and '
                  'Cross-Origin-Embedder-Policy: credentialless (or '
                  'require-corp).',
      ),
    );
  }

  _addDuplicateNetworkFindings(coldBoot, findings);
  _addLargeColdAssetFinding(coldBoot, findings);
}

void _addDuplicateNetworkFindings(
  ColdBootMetrics coldBoot,
  List<AuditFinding> findings,
) {
  final fontDuplicates = coldBoot.duplicateAssetUrls
      .where(_fontUrlPattern.hasMatch)
      .toList();
  final otherDuplicates = coldBoot.duplicateAssetUrls
      .where((String u) => !_fontUrlPattern.hasMatch(u))
      .toList();

  if (fontDuplicates.isNotEmpty) {
    findings.add(
      AuditFinding(
        id: FindingId.probeDuplicateFontFetches,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Duplicate font fetches on cold boot',
        detail:
            '${fontDuplicates.length} font URL(s) fetched multiple times '
            'over the network: ${fontDuplicates.take(4).join(', ')}.',
        remediation:
            'Deduplicate FontManifest declarations and ensure preload/CORS '
            'credentials match Flutter font requests.',
      ),
    );
  }

  if (otherDuplicates.isNotEmpty) {
    findings.add(
      AuditFinding(
        id: FindingId.probeDuplicateAssetFetches,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Duplicate static asset fetches on cold boot',
        detail:
            '${otherDuplicates.length} asset URL(s) fetched multiple times '
            'over the network: ${otherDuplicates.take(4).join(', ')}.',
        remediation:
            'Eliminate redundant preloads or mismatched credential modes '
            'that bypass browser cache reuse.',
      ),
    );
  }
}

void _addLargeColdAssetFinding(
  ColdBootMetrics coldBoot,
  List<AuditFinding> findings,
) {
  final offenders = coldBoot.topAssets.where(_isLargeNonCodeAsset).toList();
  if (offenders.isEmpty) return;

  var totalBytes = 0;
  for (final a in offenders) {
    totalBytes += a.wireBytes;
  }
  final summary = offenders.take(4).map(_formatColdAssetSample).join(', ');
  final extra = offenders.length > 4
      ? ', and ${offenders.length - 4} more'
      : '';
  final hasImages = offenders.any((TopColdAsset a) => a.category == 'image');
  final remediation = hasImages
      ? 'Strip EXIF/ICC metadata and recompress large images (WebP/AVIF or '
            'quality-80 JPEG), and defer off-screen or inactive-tab assets '
            'past initial boot.'
      : 'Subset large fonts (pyftsubset / Material tree-shaking) or defer '
            'heavy non-critical assets past initial boot.';
  findings.add(
    AuditFinding(
      id: FindingId.probeLargeNonCodeAssets,
      severity: FindingSeverity.warn,
      owner: FindingOwner.app,
      title: 'Large non-code asset(s) fetched on cold boot',
      detail:
          '${offenders.length} non-code asset(s) transferred $totalBytes '
          'wire bytes during initial load: $summary$extra.',
      remediation: remediation,
      impactBytes: totalBytes,
    ),
  );
}

bool _isLargeNonCodeAsset(TopColdAsset asset) {
  if (asset.category == 'engine' ||
      asset.category == 'app_code' ||
      asset.category == 'script') {
    return false;
  }
  if (asset.wireBytes >= _largeColdAssetMinBytes) return true;
  final pct = asset.percentOfColdBoot ?? 0.0;
  return asset.wireBytes >= _largeColdAssetPctMinBytes &&
      pct >= _largeColdAssetMinPercent;
}

String _formatColdAssetSample(TopColdAsset asset) {
  final pct = asset.percentOfColdBoot != null
      ? ', ${asset.percentOfColdBoot}% of cold boot'
      : '';
  return '${asset.path} (${asset.wireBytes} B$pct)';
}

void _addWarmReloadFindings(
  WarmReloadMetrics warm,
  List<AuditFinding> findings,
) {
  final highRevalRatio =
      warm.requestCount > 0 &&
      warm.revalidated304Count >= 3 &&
      (warm.revalidated304Count / warm.requestCount) >= 0.4;
  final excessiveRevalidations =
      warm.revalidated304Count >= 5 || highRevalRatio;
  if (excessiveRevalidations) {
    findings.add(
      AuditFinding(
        id: FindingId.probeExcessive304Revalidations,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Excessive HTTP 304 revalidations on warm reload',
        detail:
            'Warm reload triggered ${warm.revalidated304Count} HTTP 304 '
            'revalidation(s) across ${warm.requestCount} request(s) '
            '(${warm.fromDiskCacheCount} direct disk-cache hit(s)).',
        remediation:
            'Use content-hashed filenames with '
            'Cache-Control: public, max-age=31536000, immutable so warm '
            'loads skip round-trip 304 checks.',
      ),
    );
  }

  final uncachedWarm =
      warm.coldWireBytes > 64 * 1024 &&
      warm.warmWireBytes > (warm.coldWireBytes * 0.5);
  if (uncachedWarm) {
    findings.add(
      AuditFinding(
        id: FindingId.probeUncachedWarmPayloads,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Warm reload re-downloaded core payloads over the network',
        detail:
            'Warm reload transferred ${warm.warmWireBytes} wire bytes vs. '
            '${warm.coldWireBytes} cold bytes (${warm.fromDiskCacheCount} '
            'disk-cache hit(s), ${warm.uncachedNetworkCount} uncached 200s).',
        remediation:
            'Remove no-store / short max-age from hashed Wasm, JS, and '
            'asset responses so the browser disk cache serves repeat visits.',
        impactBytes: warm.warmWireBytes,
      ),
    );
  }

  if (!excessiveRevalidations && !uncachedWarm && warm.coldWireBytes > 0) {
    final entrypointNote = warm.entrypointDiskCachedWithMaxAge
        ? ' Note: entrypoint(s) skipped 304 revalidation due to '
              '"${warm.entrypointCacheControl ?? 'positive max-age'}", '
              'which can serve stale builds within that TTL window.'
        : '';
    findings.add(
      AuditFinding(
        id: FindingId.probeWarmCacheOk,
        severity: FindingSeverity.ok,
        owner: FindingOwner.app,
        title: 'Warm reload served assets efficiently from disk cache',
        detail:
            'Wire bytes dropped from ${warm.coldWireBytes} to '
            '${warm.warmWireBytes} (${warm.fromDiskCacheCount} disk-cache '
            'hit(s), ${warm.revalidated304Count} 304 revalidation(s)).'
            '$entrypointNote',
      ),
    );
  }
}

void _addA11yTreeFindings(A11yProbeSummary a11y, List<AuditFinding> findings) {
  if (a11y.stutteredLabels.isNotEmpty) {
    final sampleLabels = a11y.stutteredLabels
        .take(4)
        .map((String s) => '"$s"')
        .join(', ');
    findings.add(
      AuditFinding(
        id: FindingId.probeStutteredA11yLabels,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Stuttered duplicate accessibility labels detected',
        detail:
            'Found ${a11y.stutteredLabels.length} duplicated label(s): '
            '$sampleLabels.',
        remediation:
            'Avoid duplicating identical Tooltip messages and Semantics '
            'labels on the same control (use excludeFromSemantics on one).',
      ),
    );
  }

  if (a11y.unlabeledInputCount > 0) {
    final sampleInputs = a11y.unlabeledInputs.take(4).join(', ');
    findings.add(
      AuditFinding(
        id: FindingId.probeUnlabeledInputs,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Unlabeled input/textarea control(s) (WCAG 4.1.2)',
        detail:
            'Found ${a11y.unlabeledInputCount} editable control(s) missing '
            'an accessible name ($sampleInputs).',
        remediation:
            'Provide InputDecoration.labelText or Semantics(label: ...) on '
            'every text field and interactive input.',
      ),
    );
  }

  final populatedTree =
      a11y.domSemanticsNodeCount >= 10 || a11y.axNonIgnoredNodeCount >= 10;
  if (populatedTree && a11y.missingStructuralRoles.contains('heading')) {
    findings.add(
      AuditFinding(
        id: FindingId.probeMissingHeadingRole,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Missing heading role in accessibility tree',
        detail:
            'Populated semantics tree (${a11y.domSemanticsNodeCount} DOM / '
            '${a11y.axNonIgnoredNodeCount} AX nodes) has no heading role.',
        remediation:
            'Mark the primary page or section title with '
            'Semantics(header: true) or headingLevel.',
      ),
    );
  }

  _addUnlabeledInteractiveFinding(a11y, findings);
  _addSmallHitTargetFinding(a11y, findings);

  if (a11y.hasRootWrappingMenubar) {
    findings.add(
      const AuditFinding(
        id: FindingId.probeRootWrappingMenubar,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Root-wrapping role="menubar" encloses page content',
        detail:
            'A top-level role="menubar" container wraps primary page '
            'content, causing screen readers to treat document controls as '
            'menu items.',
        remediation:
            'Scope MenuBar/PlatformMenuBar to the toolbar header instead of '
            'wrapping the full page body.',
      ),
    );
  }
}

void _addUnlabeledInteractiveFinding(
  A11yProbeSummary a11y,
  List<AuditFinding> findings,
) {
  if (a11y.unlabeledInteractiveCount <= 0) return;
  final controls = a11y.unlabeledInteractiveControls;
  final sample = controls
      .take(4)
      .map((UnlabeledInteractiveControl c) => c.displayLabel)
      .join(', ');
  final extra = a11y.unlabeledInteractiveCount > 4
      ? ', and ${a11y.unlabeledInteractiveCount - 4} more'
      : '';
  final hasWrappedTooltip = controls.any(
    (UnlabeledInteractiveControl c) => c.ancestorLabel != null,
  );
  findings.add(
    AuditFinding(
      id: FindingId.probeUnlabeledInteractive,
      severity: FindingSeverity.warn,
      owner: FindingOwner.app,
      title: 'Unlabeled focusable interactive control(s) (WCAG 4.1.2)',
      detail:
          'Found ${a11y.unlabeledInteractiveCount} focusable interactive '
          'AXNode(s) with an empty accessible name: $sample$extra.',
      remediation: hasWrappedTooltip
          ? 'Pass tooltip: directly on IconButton (or use '
                'Semantics(label: ..., button: true)) instead of wrapping an '
                'unlabeled button inside an outer Tooltip widget.'
          : 'Provide an explicit accessible name via IconButton.tooltip, '
                'Semantics(label: ...), or visible button text.',
    ),
  );
}

void _addSmallHitTargetFinding(
  A11yProbeSummary a11y,
  List<AuditFinding> findings,
) {
  if (a11y.smallHitTargetCount <= 0) return;
  final targets = a11y.smallHitTargets;
  final sample = targets
      .take(4)
      .map((SmallHitTarget t) => t.displayLabel)
      .join(', ');
  final extra = a11y.smallHitTargetCount > 4
      ? ', and ${a11y.smallHitTargetCount - 4} more'
      : '';
  findings.add(
    AuditFinding(
      id: FindingId.probeSmallHitTarget,
      severity: FindingSeverity.warn,
      owner: FindingOwner.app,
      title: 'Focusable target(s) smaller than 24x24px (WCAG 2.5.8)',
      detail:
          'Found ${a11y.smallHitTargetCount} focusable control(s) below '
          '24x24px minimum target size: $sample$extra.',
      remediation:
          'Increase padding or minimumSize (MaterialTapTargetSize / '
          'ConstrainedBox) so interactive controls meet at least 24x24 CSS '
          'pixels.',
    ),
  );
}

void _addImeAndKeyboardFindings(
  A11yProbeSummary a11y,
  List<AuditFinding> findings,
) {
  if (a11y.hasOffscreenImeTrap) {
    final sample = a11y.offscreenImeInputs.first;
    findings.add(
      AuditFinding(
        id: FindingId.probeOffscreenImeTrap,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: 'Off-screen <flt-text-editing-host> IME trap detected',
        detail:
            '${a11y.offscreenImeInputs.length} editing input(s) inside '
            '<flt-text-editing-host> positioned off-screen (e.g. '
            '<${sample.tag}> at (${sample.x}, ${sample.y})).',
        remediation:
            'Ensure custom text editors report active editable geometry and '
            'transforms to TextInputConnection so IME candidate windows and '
            'magnifiers stay aligned with the caret.',
      ),
    );
  }

  if (a11y.keyboardTrapDetected) {
    findings.add(
      AuditFinding(
        id: FindingId.probeKeyboardFocusTrap,
        severity: FindingSeverity.fail,
        owner: FindingOwner.app,
        title: 'Keyboard focus trap detected (WCAG 2.1.2)',
        detail:
            'Repeated Tab, Shift+Tab, and Escape key presses could not '
            'move focus away from ${a11y.keyboardTrapElement ?? 'element'}.',
        remediation:
            'Allow Tab/Shift+Tab traversal or an explicit Escape exit from '
            'custom focusable editors and modal widgets.',
      ),
    );
  }

  if (a11y.silentReparentBlurCount > 0) {
    findings.add(
      AuditFinding(
        id: FindingId.probeSilentReparentBlur,
        severity: FindingSeverity.warn,
        owner: FindingOwner.platform,
        title: 'Silent DOM reparenting focus loss (WCAG 2.4.3)',
        detail:
            'Detected ${a11y.silentReparentBlurCount} silent focus drop(s) '
            'during DOM node removal/reparenting without an explicit '
            'blur() call.',
        remediation:
            'Keep stable semantics boundaries around focused controls and '
            'upgrade to a Flutter Web engine build preserving DOM focus '
            'across role updates.',
        upstreamIssue: _reparentBlurUpstreamIssue,
      ),
    );
  }
}

void _addA11yFocusFindings(
  A11yProbeSummary a11y, {
  required bool a11yFocusRequested,
  required List<AuditFinding> findings,
}) {
  if (!a11yFocusRequested && a11y.focusContrastSamples.isEmpty) return;
  final measured = a11y.focusContrastSamples
      .where((FocusContrastSample s) => !s.skipped && s.contrastRatio != null)
      .toList();
  if (measured.isEmpty) {
    if (a11y.focusContrastSamples.isNotEmpty) {
      findings.add(
        AuditFinding(
          id: FindingId.probeFocusSamplingSkipped,
          severity: FindingSeverity.info,
          owner: FindingOwner.app,
          title: 'Focus contrast sampling skipped for all sampled controls',
          detail:
              '${a11y.focusContrastSamples.length} focusable control(s) '
              'could not be measured (e.g. '
              '${a11y.focusContrastSamples.first.skipReason ?? 'skipped'}).',
        ),
      );
    }
    return;
  }

  final m3Capped = measured
      .where((FocusContrastSample s) => s.isM3TenPercentCeiling)
      .toList();
  final otherLow = measured
      .where(
        (FocusContrastSample s) =>
            !s.passesWcag1411 && !s.isM3TenPercentCeiling,
      )
      .toList();

  if (m3Capped.isNotEmpty) {
    final ratios =
        m3Capped.map((FocusContrastSample s) => s.contrastRatio!).toList()
          ..sort();
    findings.add(
      AuditFinding(
        id: FindingId.probeM3FocusContrastCeiling,
        severity: FindingSeverity.warn,
        owner: FindingOwner.platform,
        title:
            'Material 3 default 0.10-alpha focus contrast ceiling '
            '(<= 1.35:1, WCAG 1.4.11)',
        detail:
            '${m3Capped.length} of ${measured.length} sampled control(s) '
            'measured ${ratios.first.toStringAsFixed(2)}:1-'
            '${ratios.last.toStringAsFixed(2)}:1 (< 3.0:1). Default M3 '
            '0.10-opacity focus overlays mathematically cap near 1.26:1.',
        remediation:
            'Add an explicit >= 3.0:1 focus outline via ButtonStyle.side or '
            'FocusableActionDetector while tracking upstream Flutter '
            'focus-ring defaults.',
        upstreamIssue: _m3FocusUpstreamIssue,
      ),
    );
  }

  if (otherLow.isNotEmpty) {
    final examples = otherLow
        .take(4)
        .map(
          (FocusContrastSample s) =>
              '${s.displayLabel} (${s.contrastRatio!.toStringAsFixed(2)}:1)',
        )
        .join(', ');
    final extra = otherLow.length > 4
        ? ', and ${otherLow.length - 4} more'
        : '';
    final hasImperceptible = otherLow.any(
      (FocusContrastSample s) => s.contrastRatio! < 1.06,
    );
    findings.add(
      AuditFinding(
        id: FindingId.probeFocusContrastLow,
        severity: FindingSeverity.warn,
        owner: FindingOwner.app,
        title: hasImperceptible
            ? 'Missing or imperceptible keyboard focus indicator '
                  '(WCAG 2.4.7 / 1.4.11)'
            : 'Low keyboard focus indicator contrast (< 3.0:1, WCAG 1.4.11)',
        detail:
            '${otherLow.length} control(s) failed keyboard focus visibility '
            '/ contrast: $examples$extra.',
        remediation:
            'Render a high-contrast (>= 3.0:1) visual focus indicator for '
            'keyboard focus states.',
      ),
    );
  }

  if (m3Capped.isEmpty && otherLow.isEmpty) {
    findings.add(
      AuditFinding(
        id: FindingId.probeFocusContrastOk,
        severity: FindingSeverity.ok,
        owner: FindingOwner.app,
        title: 'Sampled controls pass WCAG 1.4.11 focus contrast',
        detail:
            'All ${measured.length} measured focusable control(s) achieved '
            '>= 3.0:1 focus indicator contrast.',
      ),
    );
  }
}

/// Returns `true` if [renderer] indicates a headless software WebGL engine.
bool _isSoftwareWebglRenderer(String? renderer) =>
    renderer != null && _softwareRendererPattern.hasMatch(renderer);

/// Returns `true` when [label] repeats the same phrase back-to-back
/// (e.g. `"Bold (Ctrl+B) Bold (Ctrl+B)"`).
bool isStutteredLabel(String label) {
  final normalized = label.trim().replaceAll(RegExp(r'\s+'), ' ');
  if (normalized.length < 7) return false;
  final match = _stutteredLabelPattern.firstMatch(normalized);
  if (match != null && _hasAsciiLetterPattern.hasMatch(match.group(1)!)) {
    return true;
  }
  return _hasAdjacentDuplicateLines(label);
}

bool _hasAdjacentDuplicateLines(String label) {
  if (!label.contains('\n')) return false;
  final lines = label
      .split('\n')
      .map((String s) => s.trim())
      .where((String s) => s.length >= 3)
      .toList();
  for (var i = 1; i < lines.length; i++) {
    final prev = lines[i - 1];
    if (prev.toLowerCase() == lines[i].toLowerCase() &&
        _hasAsciiLetterPattern.hasMatch(prev)) {
      return true;
    }
  }
  return false;
}

/// Filters [labels] to stuttered duplicates and collapses whitespace variants
/// (such as DOM newline vs AXTree space-collapsed duplicates).
List<String> dedupeStutteredLabels(Iterable<String> labels) {
  final unique = <String>{};
  for (final raw in labels) {
    if (!isStutteredLabel(raw)) continue;
    final normalized = raw.trim().replaceAll(_whitespaceRunPattern, ' ');
    if (normalized.isNotEmpty) {
      unique.add(normalized);
    }
  }
  return unique.toList()..sort();
}

/// Detects a WCAG 2.1.2 keyboard focus trap from recorded [steps].
///
/// Requires at least two focusable controls on the page so single-control
/// views are never falsely flagged.
({bool trapped, String? element}) detectKeyboardTrap(
  List<KeyboardStep> steps, {
  required int focusableCount,
}) {
  if (focusableCount < 2 || steps.length < 4) {
    return (trapped: false, element: null);
  }
  final tabSteps = steps
      .where((KeyboardStep s) => s.key == 'Tab' && !s.isBody)
      .toList();
  if (tabSteps.length < 3) return (trapped: false, element: null);

  final stuckKey = tabSteps.last.targetKey;
  if (_countTrailingTargetRun(tabSteps, stuckKey) < 3) {
    return (trapped: false, element: null);
  }

  final escaped = steps.any(
    (KeyboardStep s) =>
        (s.key == 'Shift+Tab' || s.key == 'Escape') && s.targetKey != stuckKey,
  );
  if (escaped) return (trapped: false, element: null);
  return (trapped: true, element: tabSteps.last.displayLabel);
}

int _countTrailingTargetRun(List<KeyboardStep> steps, String key) {
  var count = 0;
  for (var i = steps.length - 1; i >= 0; i--) {
    if (steps[i].targetKey != key) break;
    count++;
  }
  return count;
}

/// Finds asset URLs fetched redundantly over the network during a load.
List<String> findDuplicateAssetUrls(List<CdpNetworkRecord> requests) {
  final counts = <String, int>{};
  for (final rec in requests) {
    if (!_isCountableNetworkAsset(rec)) continue;
    final normalized = _normalizeAssetUrl(rec.url);
    counts[normalized] = (counts[normalized] ?? 0) + 1;
  }
  final duplicates =
      counts.entries
          .where((MapEntry<String, int> e) => e.value >= 2)
          .map((MapEntry<String, int> e) => e.key)
          .toList()
        ..sort();
  return duplicates;
}

bool _isCountableNetworkAsset(CdpNetworkRecord rec) {
  if (rec.method.toUpperCase() != 'GET') return false;
  if (rec.failure != null || rec.fromMemoryCache) return false;
  if (rec.status != 200 && rec.status != 304) return false;
  final lower = rec.url.toLowerCase();
  return lower.startsWith('http://') || lower.startsWith('https://');
}

String _normalizeAssetUrl(String rawUrl) {
  final parsed = Uri.tryParse(rawUrl);
  if (parsed == null) return rawUrl;
  return parsed.removeFragment().toString();
}
