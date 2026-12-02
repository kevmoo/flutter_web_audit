/// JavaScript helper snippets injected or evaluated over Chrome DevTools
/// Protocol by `CdpProbe`.
///
/// Every snippet is self-contained, guards against missing Flutter/Skwasm
/// globals, traverses open shadow roots, and is strictly public OSS code.
library;

/// Script installed via `Page.addScriptToEvaluateOnNewDocument` to observe
/// long tasks (>50ms) and Flutter view/canvas first-mount timing from t=0.
const String coldBootMonitorScript = r'''
(() => {
  if (window.__fwaProbe) return;
  const state = {
    longTasks: [],
    flutterViewMountMs: null,
    canvasMountMs: null,
    firstPostBootRafMs: null,
    rafScheduled: false,
  };
  window.__fwaProbe = state;

  function collectRoots() {
    const roots = [document];
    const seen = new Set(roots);
    const queue = document.documentElement ? [document.documentElement] : [];
    while (queue.length > 0) {
      const node = queue.shift();
      if (!node || !node.querySelectorAll) continue;
      if (node.shadowRoot && !seen.has(node.shadowRoot)) {
        seen.add(node.shadowRoot);
        roots.push(node.shadowRoot);
        queue.push(node.shadowRoot);
      }
      const hosts = node.querySelectorAll(
        'flutter-view, flt-glass-pane, [data-flutter-view]'
      );
      for (const host of hosts) {
        if (host.shadowRoot && !seen.has(host.shadowRoot)) {
          seen.add(host.shadowRoot);
          roots.push(host.shadowRoot);
          queue.push(host.shadowRoot);
        }
      }
    }
    return roots;
  }

  function queryDeep(selector) {
    for (const root of collectRoots()) {
      const el = root.querySelector(selector);
      if (el) return el;
    }
    return null;
  }

  function schedulePostBootRaf() {
    if (state.rafScheduled || typeof requestAnimationFrame !== 'function') {
      return;
    }
    state.rafScheduled = true;
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        if (state.firstPostBootRafMs === null) {
          state.firstPostBootRafMs = Math.round(performance.now());
        }
      });
    });
  }

  function scan() {
    const now = Math.round(performance.now());
    if (state.flutterViewMountMs === null) {
      if (queryDeep('flutter-view, flt-glass-pane')) {
        state.flutterViewMountMs = now;
      }
    }
    if (state.canvasMountMs === null) {
      if (queryDeep('canvas')) {
        state.canvasMountMs = now;
        schedulePostBootRaf();
      }
    }
    if (state.flutterViewMountMs !== null && !state.rafScheduled) {
      if (queryDeep('flt-semantics-placeholder')) {
        schedulePostBootRaf();
      }
    }
    return state;
  }

  state.scan = scan;

  try {
    if (typeof PerformanceObserver !== 'undefined') {
      const observer = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (entry.duration > 50 && state.longTasks.length < 200) {
            state.longTasks.push(Math.round(entry.duration));
          }
        }
      });
      observer.observe({ entryTypes: ['longtask'] });
    }
  } catch (_) {}

  function attachMutationObserver() {
    scan();
    if (!document.documentElement || typeof MutationObserver === 'undefined') {
      return;
    }
    try {
      const mo = new MutationObserver(() => scan());
      mo.observe(document.documentElement, {
        childList: true,
        subtree: true,
      });
    } catch (_) {}
  }

  if (document.documentElement) {
    attachMutationObserver();
  } else {
    document.addEventListener('DOMContentLoaded', attachMutationObserver, {
      once: true,
    });
  }
})();
''';

/// Polls DOM readiness for Flutter views, canvases, semantics placeholders,
/// and mounted `<iframe>` wrappers (including JS-hydrated SPAs).
const String readinessCheckScript = r'''
(() => {
  const probe = window.__fwaProbe;
  if (probe && typeof probe.scan === 'function') {
    probe.scan();
  }

  const roots = [document];
  const seen = new Set(roots);
  const stack = document.documentElement ? [document.documentElement] : [];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || !cur.querySelectorAll) continue;
    if (cur.shadowRoot && !seen.has(cur.shadowRoot)) {
      seen.add(cur.shadowRoot);
      roots.push(cur.shadowRoot);
      stack.push(cur.shadowRoot);
    }
    for (const host of cur.querySelectorAll('flutter-view, flt-glass-pane')) {
      if (host.shadowRoot && !seen.has(host.shadowRoot)) {
        seen.add(host.shadowRoot);
        roots.push(host.shadowRoot);
        stack.push(host.shadowRoot);
      }
    }
  }

  function hasSelector(sel) {
    for (const r of roots) {
      if (r.querySelector(sel)) return true;
    }
    return false;
  }

  const hasFlutterView = hasSelector('flutter-view, flt-glass-pane');
  const hasCanvas = hasSelector('canvas');
  const hasPlaceholder = hasSelector('flt-semantics-placeholder');
  const hasFlutterScripts = Boolean(
    window._flutter ||
    window.flutterConfiguration ||
    document.querySelector(
      'script[src*="flutter_bootstrap"], ' +
      'script[src*="flutter.js"], ' +
      'script[src*="main.dart"]'
    )
  );

  const iframes = [];
  for (const r of roots) {
    for (const frame of r.querySelectorAll('iframe[src]')) {
      const src = (frame.src || frame.getAttribute('src') || '').trim();
      if (!src) continue;
      const rect = frame.getBoundingClientRect();
      iframes.push({
        src,
        inert: Boolean(frame.inert || frame.hasAttribute('inert')),
        loading: frame.getAttribute('loading') || null,
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      });
    }
  }

  return {
    ready: hasFlutterView || hasPlaceholder || hasCanvas,
    hasFlutterView,
    hasCanvas,
    hasSemanticsPlaceholder: hasPlaceholder,
    hasFlutterScripts,
    readyState: document.readyState,
    flutterViewMountMs: probe ? probe.flutterViewMountMs : null,
    canvasMountMs: probe ? probe.canvasMountMs : null,
    firstPostBootRafMs: probe ? probe.firstPostBootRafMs : null,
    iframes,
  };
})();
''';

/// Safely inspects Flutter globals, Skwasm/CanvasKit runtime capabilities,
/// `crossOriginIsolated`, WebGL2 renderer identity, and cold boot timings.
///
/// Never throws `ReferenceError` on CanvasKit, dart2js, or non-Flutter pages.
const String runtimeFingerprintScript = r'''
(() => {
  const probe = window.__fwaProbe || null;
  if (probe && typeof probe.scan === 'function') {
    probe.scan();
  }

  const roots = [document];
  const seen = new Set(roots);
  for (const host of document.querySelectorAll('flutter-view, flt-glass-pane')) {
    if (host.shadowRoot && !seen.has(host.shadowRoot)) {
      seen.add(host.shadowRoot);
      roots.push(host.shadowRoot);
    }
  }

  function hasSelector(sel) {
    for (const r of roots) {
      if (r.querySelector(sel)) return true;
    }
    return false;
  }

  const flutterGlobal = typeof window._flutter !== 'undefined'
    ? window._flutter
    : null;
  const flutterConfig = typeof window.flutterConfiguration !== 'undefined'
    ? window.flutterConfiguration
    : null;
  const skwasm = typeof window._flutter_skwasmInstance !== 'undefined'
    ? window._flutter_skwasmInstance
    : null;
  const canvasKit = typeof window.flutterCanvasKit !== 'undefined'
    ? window.flutterCanvasKit
    : null;

  let skwasmMultiThreaded = null;
  let skwasmIsWimp = null;
  let skwasmLinearHeapBytes = null;
  if (skwasm && typeof skwasm === 'object') {
    try {
      if (typeof skwasm.skwasm_isMultiThreaded === 'function') {
        skwasmMultiThreaded = Boolean(skwasm.skwasm_isMultiThreaded());
      }
    } catch (_) {}
    try {
      if (typeof skwasm.skwasm_isWimp === 'function') {
        skwasmIsWimp = Boolean(skwasm.skwasm_isWimp());
      }
    } catch (_) {}
    try {
      if (skwasm.HEAPU8 && typeof skwasm.HEAPU8.byteLength === 'number') {
        skwasmLinearHeapBytes = skwasm.HEAPU8.byteLength;
      } else if (
        skwasm.wasmMemory &&
        skwasm.wasmMemory.buffer &&
        typeof skwasm.wasmMemory.buffer.byteLength === 'number'
      ) {
        skwasmLinearHeapBytes = skwasm.wasmMemory.buffer.byteLength;
      }
    } catch (_) {}
  }

  let engineRevision = null;
  try {
    const rev = flutterGlobal?.buildConfig?.engineRevision;
    if (typeof rev === 'string' && rev.length > 0) {
      engineRevision = rev;
    }
  } catch (_) {}

  let webglRenderer = null;
  let webglVendor = null;
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        webglRenderer = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL));
        webglVendor = String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL));
      } else {
        webglRenderer = String(gl.getParameter(gl.RENDERER));
        webglVendor = String(gl.getParameter(gl.VENDOR));
      }
      const loseExt = gl.getExtension('WEBGL_lose_context');
      if (loseExt && typeof loseExt.loseContext === 'function') {
        loseExt.loseContext();
      }
    }
  } catch (_) {}

  return {
    href: String(window.location.href || ''),
    hasFlutterView: hasSelector('flutter-view, flt-glass-pane'),
    hasCanvas: hasSelector('canvas'),
    hasFlutterGlobal: Boolean(flutterGlobal),
    hasFlutterConfiguration: Boolean(flutterConfig),
    hasSkwasmInstance: Boolean(skwasm),
    hasCanvasKit: Boolean(canvasKit),
    skwasmMultiThreaded,
    skwasmIsWimp,
    skwasmLinearHeapBytes,
    crossOriginIsolated: Boolean(window.crossOriginIsolated),
    engineRevision,
    webglRenderer,
    webglVendor,
    flutterViewMountMs: probe ? probe.flutterViewMountMs : null,
    canvasMountMs: probe ? probe.canvasMountMs : null,
    firstPostBootRafMs: probe ? probe.firstPostBootRafMs : null,
    longTasks: probe && Array.isArray(probe.longTasks)
      ? probe.longTasks.slice(0, 200)
      : [],
  };
})();
''';

/// Injects the DOM focus/blur and `MutationObserver` reparenting tracer to
/// detect silent focus drops (`silentReparentBlur`) without explicit `.blur()`.
const String focusReparentTracerScript = r'''
(() => {
  if (window.__fwaFocusTracer) return { installed: true };
  const tracer = {
    explicitBlurDepth: 0,
    lastFocused: null,
    lastDomRemovalAt: 0,
    lastRecordAt: 0,
    silentReparentBlurs: [],
  };
  window.__fwaFocusTracer = tracer;

  const origBlur = HTMLElement.prototype.blur;
  if (typeof origBlur === 'function') {
    HTMLElement.prototype.blur = function(...args) {
      tracer.explicitBlurDepth++;
      try {
        return origBlur.apply(this, args);
      } finally {
        tracer.explicitBlurDepth = Math.max(0, tracer.explicitBlurDepth - 1);
      }
    };
  }

  function deepActiveElement() {
    let el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) {
      el = el.shadowRoot.activeElement;
    }
    return el;
  }

  function describeEl(el) {
    if (!el || !el.tagName) return 'unknown';
    const tag = el.tagName.toLowerCase();
    const id = el.id ? '#' + el.id : '';
    const role = el.getAttribute ? (el.getAttribute('role') || '') : '';
    const label = el.getAttribute ? (el.getAttribute('aria-label') || '') : '';
    return [tag + id, role ? 'role=' + role : '', label ? '"' + label + '"' : '']
      .filter(Boolean)
      .join(' ');
  }

  function recordSilentBlur(target, reason) {
    const now = Date.now();
    if (now - tracer.lastRecordAt < 15 && tracer.silentReparentBlurs.length > 0) {
      return;
    }
    tracer.lastRecordAt = now;
    if (tracer.silentReparentBlurs.length < 50) {
      tracer.silentReparentBlurs.push({
        target: describeEl(target),
        reason,
        disconnected: Boolean(target && !target.isConnected),
      });
    }
  }

  document.addEventListener('focusin', (e) => {
    const target = e.composedPath ? e.composedPath()[0] : e.target;
    if (target && target !== document.body && target !== document.documentElement) {
      tracer.lastFocused = target;
    }
  }, true);

  document.addEventListener('blur', (e) => {
    if (tracer.explicitBlurDepth > 0 || e.relatedTarget !== null) return;
    const target = e.composedPath ? e.composedPath()[0] : e.target;
    if (!target || target === document.body || target === document.documentElement) {
      return;
    }
    Promise.resolve().then(() => {
      if (tracer.explicitBlurDepth > 0) return;
      const active = deepActiveElement();
      const droppedToBody = !active ||
        active === document.body ||
        active === document.documentElement;
      const detached = !target.isConnected;
      const recentRemoval = (Date.now() - tracer.lastDomRemovalAt) < 120;
      if (detached || (droppedToBody && recentRemoval)) {
        recordSilentBlur(
          target,
          detached ? 'blur_detached_element' : 'blur_after_dom_removal'
        );
      }
    });
  }, true);

  function observeRoot(root) {
    if (!root || typeof MutationObserver === 'undefined') return;
    try {
      const mo = new MutationObserver((records) => {
        let removedAny = false;
        for (const rec of records) {
          if (rec.removedNodes && rec.removedNodes.length > 0) {
            removedAny = true;
            tracer.lastDomRemovalAt = Date.now();
          }
        }
        if (!removedAny || tracer.explicitBlurDepth > 0) return;
        const prev = tracer.lastFocused;
        if (!prev) return;
        const active = deepActiveElement();
        const droppedToBody = !active ||
          active === document.body ||
          active === document.documentElement;
        if (!prev.isConnected && droppedToBody) {
          recordSilentBlur(prev, 'mutation_detached_active_element');
          tracer.lastFocused = null;
        }
      });
      mo.observe(root, { childList: true, subtree: true });
    } catch (_) {}
  }

  if (document.documentElement) {
    observeRoot(document.documentElement);
  }
  for (const host of document.querySelectorAll('flutter-view, flt-glass-pane')) {
    if (host.shadowRoot) observeRoot(host.shadowRoot);
  }
  return { installed: true };
})();
''';

/// Finds and clicks `<flt-semantics-placeholder>` across light and open shadow
/// DOM so Flutter Web populates `<flt-semantics-host>`.
const String activateSemanticsScript = r'''
(() => {
  const roots = [document];
  const seen = new Set(roots);
  const stack = document.documentElement ? [document.documentElement] : [];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || !cur.querySelectorAll) continue;
    if (cur.shadowRoot && !seen.has(cur.shadowRoot)) {
      seen.add(cur.shadowRoot);
      roots.push(cur.shadowRoot);
      stack.push(cur.shadowRoot);
    }
    for (const host of cur.querySelectorAll('flutter-view, flt-glass-pane')) {
      if (host.shadowRoot && !seen.has(host.shadowRoot)) {
        seen.add(host.shadowRoot);
        roots.push(host.shadowRoot);
        stack.push(host.shadowRoot);
      }
    }
  }

  let placeholder = null;
  let semanticsCount = 0;
  for (const r of roots) {
    if (!placeholder) {
      placeholder = r.querySelector(
        'flt-semantics-placeholder, [aria-label="Enable accessibility"]'
      );
    }
    semanticsCount += r.querySelectorAll('flt-semantics').length;
  }

  let clicked = false;
  if (placeholder && typeof placeholder.click === 'function') {
    placeholder.click();
    clicked = true;
  }
  return {
    placeholderFound: Boolean(placeholder),
    clicked,
    semanticsCount,
  };
})();
''';

/// Counts `<flt-semantics>` nodes across light and open shadow roots.
const String countSemanticsNodesScript = r'''
(() => {
  const roots = [document];
  const seen = new Set(roots);
  for (const host of document.querySelectorAll('flutter-view, flt-glass-pane')) {
    if (host.shadowRoot && !seen.has(host.shadowRoot)) {
      seen.add(host.shadowRoot);
      roots.push(host.shadowRoot);
    }
  }
  let count = 0;
  for (const r of roots) {
    count += r.querySelectorAll('flt-semantics').length;
  }
  return count;
})();
''';

/// Collects DOM semantics nodes, roles, labels, unlabeled inputs, root-wrapping
/// `role="menubar"`, `<flt-text-editing-host>` IME geometry, focusable targets,
/// and recorded `silentReparentBlur` events across light and open shadow roots.
const String inspectDomA11yScript = r'''
(() => {
  const roots = [document];
  const seen = new Set(roots);
  const stack = document.documentElement ? [document.documentElement] : [];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || !cur.querySelectorAll) continue;
    if (cur.shadowRoot && !seen.has(cur.shadowRoot)) {
      seen.add(cur.shadowRoot);
      roots.push(cur.shadowRoot);
      stack.push(cur.shadowRoot);
    }
    for (const host of cur.querySelectorAll('flutter-view, flt-glass-pane')) {
      if (host.shadowRoot && !seen.has(host.shadowRoot)) {
        seen.add(host.shadowRoot);
        roots.push(host.shadowRoot);
        stack.push(host.shadowRoot);
      }
    }
  }

  function queryAllDeep(sel) {
    const out = [];
    for (const r of roots) {
      for (const el of r.querySelectorAll(sel)) out.push(el);
    }
    return out;
  }

  function deepActive() {
    let el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) {
      el = el.shadowRoot.activeElement;
    }
    return el;
  }

  const semanticsHosts = queryAllDeep('flt-semantics-host');
  const semanticsNodes = queryAllDeep('flt-semantics');
  const domRoles = new Set();
  const labels = new Set();

  function addLabel(raw) {
    if (typeof raw !== 'string') return;
    const t = raw.trim();
    if (t.length >= 3 && labels.size < 400) labels.add(t);
  }

  for (const el of semanticsNodes) {
    const role = (el.getAttribute('role') || '').trim().toLowerCase();
    if (role) domRoles.add(role);
    addLabel(el.getAttribute('aria-label'));
    if (el.children.length === 0) addLabel(el.textContent);
  }
  for (const el of queryAllDeep('[role], h1, h2, h3, h4, h5, h6, ul, ol, table')) {
    const tag = el.tagName.toLowerCase();
    const role = (el.getAttribute('role') || '').trim().toLowerCase();
    if (role) domRoles.add(role);
    if (/^h[1-6]$/.test(tag)) domRoles.add('heading');
    if (tag === 'ul' || tag === 'ol') domRoles.add('list');
    if (tag === 'table') domRoles.add('table');
    addLabel(el.getAttribute('aria-label'));
  }

  let hasRootWrappingMenubar = false;
  for (const mb of queryAllDeep('[role="menubar"]')) {
    const nestedSemantics = mb.querySelectorAll('flt-semantics').length;
    const wrapsContent = Boolean(
      mb.querySelector(
        '[role="main"], [role="textbox"], [role="heading"], main, h1, h2'
      )
    );
    const rect = mb.getBoundingClientRect();
    const coversViewport =
      rect.width >= window.innerWidth * 0.7 &&
      rect.height >= window.innerHeight * 0.6;
    if (wrapsContent || (nestedSemantics >= 5 && coversViewport)) {
      hasRootWrappingMenubar = true;
      break;
    }
  }

  const textEditingInputs = [];
  const editingSet = new Set();
  const activeEl = deepActive();
  for (const host of queryAllDeep('flt-text-editing-host')) {
    for (const inp of host.querySelectorAll('input, textarea')) {
      editingSet.add(inp);
      const r = inp.getBoundingClientRect();
      textEditingInputs.push({
        tag: inp.tagName.toLowerCase(),
        x: Math.round(r.x),
        y: Math.round(r.y),
        width: Math.round(r.width),
        height: Math.round(r.height),
        isActive: inp === activeEl,
        ariaHidden: inp.getAttribute('aria-hidden') === 'true',
      });
    }
  }

  function hasInputLabel(el) {
    if ((el.getAttribute('aria-label') || '').trim()) return true;
    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    if (labelledBy) {
      for (const id of labelledBy.split(/\s+/)) {
        const ref = document.getElementById(id);
        if (ref && (ref.textContent || '').trim()) return true;
      }
    }
    if ((el.getAttribute('title') || '').trim()) return true;
    if ((el.getAttribute('placeholder') || '').trim()) return true;
    if (el.labels && el.labels.length > 0) return true;
    return false;
  }

  const unlabeledInputs = [];
  for (const inp of queryAllDeep('input, textarea')) {
    const type = (inp.getAttribute('type') || '').toLowerCase();
    if (type === 'hidden' || inp.disabled) continue;
    const isHiddenHelper =
      editingSet.has(inp) && inp.getAttribute('aria-hidden') === 'true';
    if (isHiddenHelper) continue;
    if (inp.getAttribute('aria-hidden') === 'true' && inp.tabIndex < 0) {
      continue;
    }
    if (!hasInputLabel(inp)) {
      unlabeledInputs.push({
        tag: inp.tagName.toLowerCase(),
        id: inp.id || '',
        type,
        role: inp.getAttribute('role') || '',
      });
    }
  }

  const focusableSelector = [
    'flt-semantics[tabindex="0"]',
    'button:not([disabled])',
    'a[href]',
    'input:not([type="hidden"]):not([disabled])',
    'textarea:not([disabled])',
    'select:not([disabled])',
    '[tabindex="0"]',
  ].join(', ');

  const allFocusable = [];
  const seenFocusable = new Set();
  for (const el of queryAllDeep(focusableSelector)) {
    if (seenFocusable.has(el)) continue;
    seenFocusable.add(el);
    if (el.getAttribute('aria-hidden') === 'true') continue;
    if (el.tagName.toLowerCase() === 'flt-semantics-placeholder') continue;
    if (editingSet.has(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    if (r.right <= 0 || r.bottom <= 0) continue;
    if (r.x >= window.innerWidth || r.y >= window.innerHeight) continue;
    allFocusable.push(el);
  }

  const sampledElements = allFocusable.slice(0, 12);
  window.__fwaFocusTargets = sampledElements;
  const focusableControls = sampledElements.map((el, index) => {
    const r = el.getBoundingClientRect();
    return {
      index,
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      role: (el.getAttribute('role') || '').toLowerCase(),
      ariaLabel: (el.getAttribute('aria-label') || el.textContent || '')
        .trim()
        .slice(0, 80),
      x: r.x,
      y: r.y,
      width: r.width,
      height: r.height,
    };
  });

  const tracer = window.__fwaFocusTracer;
  const silentBlurs = tracer && Array.isArray(tracer.silentReparentBlurs)
    ? tracer.silentReparentBlurs
    : [];

  return {
    semanticsHostFound: semanticsHosts.length > 0,
    domSemanticsNodeCount: semanticsNodes.length,
    domRoles: Array.from(domRoles),
    candidateLabels: Array.from(labels),
    hasRootWrappingMenubar,
    textEditingInputs,
    unlabeledInputs,
    focusableCount: allFocusable.length,
    focusableControls,
    silentReparentBlurs: silentBlurs,
  };
})();
''';

/// Snapshots the deepest active DOM element (piercing open shadow roots) and
/// the current silent reparent blur count for keyboard traversal verification.
const String activeElementSnapshotScript = r'''
(() => {
  let el = document.activeElement;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  const tag = el && el.tagName ? el.tagName.toLowerCase() : 'none';
  const isBody = !el || tag === 'body' || tag === 'html' || tag === 'none';
  const rect = el && el.getBoundingClientRect
    ? el.getBoundingClientRect()
    : { x: 0, y: 0, width: 0, height: 0 };
  const tracer = window.__fwaFocusTracer;
  const silentCount = tracer && Array.isArray(tracer.silentReparentBlurs)
    ? tracer.silentReparentBlurs.length
    : 0;
  return {
    tag,
    id: (el && el.id) ? String(el.id) : '',
    role: el && el.getAttribute ? (el.getAttribute('role') || '') : '',
    ariaLabel: el && el.getAttribute
      ? (el.getAttribute('aria-label') || '').trim().slice(0, 80)
      : '',
    isBody,
    x: Math.round(rect.x),
    y: Math.round(rect.y),
    width: Math.round(rect.width),
    height: Math.round(rect.height),
    silentReparentBlurCount: silentCount,
  };
})();
''';

/// Reads silent reparenting blur records captured by the focus tracer.
const String readSilentReparentBlursScript = r'''
(() => {
  const tracer = window.__fwaFocusTracer;
  return tracer && Array.isArray(tracer.silentReparentBlurs)
    ? tracer.silentReparentBlurs
    : [];
})();
''';

/// Blurs the currently focused element cleanly and waits two animation frames
/// so a neutral "before focus" screenshot clip can be captured.
const String focusResetScript = r'''
(async () => {
  let el = document.activeElement;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  if (el && el !== document.body && typeof el.blur === 'function') {
    el.blur();
  }
  await new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(resolve))
  );
  return true;
})();
''';

/// Reads the bounding box and scroll offsets of focus sample target [index]
/// before calling `.focus()`.
String buildPrepareFocusSampleScript(int index) =>
    '''
(() => {
  const list = window.__fwaFocusTargets || [];
  const el = list[$index];
  if (!el || !el.isConnected) return { valid: false };
  const r = el.getBoundingClientRect();
  return {
    valid: true,
    x: r.x,
    y: r.y,
    width: r.width,
    height: r.height,
    scrollX: window.scrollX || 0,
    scrollY: window.scrollY || 0,
    viewportWidth: window.innerWidth || 0,
    viewportHeight: window.innerHeight || 0,
  };
})();
''';

/// Focuses sample target [index], awaits two `requestAnimationFrame` ticks,
/// and verifies the element did not shift or scroll on focus.
String buildFocusAndVerifyShiftScript(
  int index, {
  required double beforeX,
  required double beforeY,
  required double beforeWidth,
  required double beforeHeight,
  required double beforeScrollX,
  required double beforeScrollY,
}) =>
    '''
(async () => {
  const list = window.__fwaFocusTargets || [];
  const el = list[$index];
  if (!el || !el.isConnected || typeof el.focus !== 'function') {
    return { valid: false, shifted: false, focused: false };
  }
  try {
    el.focus({ preventScroll: true });
  } catch (_) {
    el.focus();
  }
  await new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(resolve))
  );
  const r = el.getBoundingClientRect();
  const sx = window.scrollX || 0;
  const sy = window.scrollY || 0;
  const shifted =
    Math.abs(r.x - ($beforeX)) > 1.5 ||
    Math.abs(r.y - ($beforeY)) > 1.5 ||
    Math.abs(r.width - ($beforeWidth)) > 1.5 ||
    Math.abs(r.height - ($beforeHeight)) > 1.5 ||
    Math.abs(sx - ($beforeScrollX)) > 1.0 ||
    Math.abs(sy - ($beforeScrollY)) > 1.0;
  let active = document.activeElement;
  while (active && active.shadowRoot && active.shadowRoot.activeElement) {
    active = active.shadowRoot.activeElement;
  }
  return {
    valid: true,
    shifted,
    focused: active === el || el.contains(active),
  };
})();
''';
