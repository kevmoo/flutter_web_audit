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

  function hasFlutterBootSignals() {
    return Boolean(
      window._flutter ||
      window.flutterConfiguration ||
      document.querySelector(
        'script[src*="flutter_bootstrap"], ' +
        'script[src*="flutter.js"], ' +
        'script[src*="main.dart"]'
      ) ||
      Array.from(document.scripts).some((s) =>
        /(?:^|\/)[^/?#]+\.dart(?:\.[0-9a-f]{8,64})?\.js(?:[?#]|$)/i.test(
          s.src || ''
        )
      )
    );
  }

  function scan() {
    const now = Math.round(performance.now());
    if (state.flutterViewMountMs === null) {
      if (queryDeep('flutter-view, flt-glass-pane')) {
        state.flutterViewMountMs = now;
      }
    }
    if (state.canvasMountMs === null) {
      const hasFlutterHost =
        state.flutterViewMountMs !== null || hasFlutterBootSignals();
      if (hasFlutterHost && queryDeep('canvas')) {
        state.canvasMountMs = now;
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
    ) ||
    Array.from(document.scripts).some((s) =>
      /(?:^|\/)[^/?#]+\.dart(?:\.[0-9a-f]{8,64})?\.js(?:[?#]|$)/i.test(
        s.src || ''
      )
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

  const hasFlutterCanvas =
    hasCanvas && (hasFlutterView || hasPlaceholder || hasFlutterScripts);

  return {
    href: String(window.location.href || ''),
    ready: hasFlutterCanvas,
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
    const wasmExports = skwasm.wasmExports || null;
    const isMultiThreadedFn =
      skwasm._skwasm_isMultiThreaded ||
      skwasm.skwasm_isMultiThreaded ||
      (wasmExports && wasmExports.skwasm_isMultiThreaded);
    const isWimpFn =
      skwasm._skwasm_isWimp ||
      skwasm.skwasm_isWimp ||
      (wasmExports && wasmExports.skwasm_isWimp);
    try {
      if (typeof isMultiThreadedFn === 'function') {
        skwasmMultiThreaded = Boolean(isMultiThreadedFn());
      }
    } catch (_) {}
    try {
      if (typeof isWimpFn === 'function') {
        skwasmIsWimp = Boolean(isWimpFn());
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
    lastFocusedChain: [],
    eventSeq: 0,
    lastRecordAt: 0,
    silentReparentBlurs: [],
  };
  window.__fwaFocusTracer = tracer;

  const removedElementInfo = new WeakMap();
  const focusedSeqByEl = new WeakMap();
  const observers = [];

  const origBlur = HTMLElement.prototype.blur;
  if (typeof origBlur === 'function') {
    HTMLElement.prototype.blur = function(...args) {
      tracer.explicitBlurDepth++;
      if (this === tracer.lastFocused) {
        tracer.lastFocused = null;
        tracer.lastFocusedChain = [];
      }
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

  function collectElementChain(node) {
    const chain = [];
    let cur = node;
    while (cur) {
      if (cur.nodeType === 1) {
        chain.push(cur);
      }
      cur = cur.parentNode || (cur.nodeType === 11 ? cur.host : null);
    }
    return chain;
  }

  function recordRemovedElements(records) {
    const now = Date.now();
    let removedAnyElement = false;
    for (const rec of records) {
      if (!rec.removedNodes || rec.removedNodes.length === 0) continue;
      for (const node of rec.removedNodes) {
        if (node && node.nodeType === 1) {
          tracer.eventSeq++;
          removedElementInfo.set(node, { ts: now, seq: tracer.eventSeq });
          removedAnyElement = true;
        }
      }
    }
    return removedAnyElement;
  }

  function drainMutations() {
    for (const mo of observers) {
      try {
        const pending = mo.takeRecords();
        if (pending && pending.length > 0) {
          recordRemovedElements(pending);
        }
      } catch (_) {}
    }
  }

  function wasRemovedSinceFocus(target, snapshotChain, now) {
    const focusSeq = focusedSeqByEl.get(target) || 0;
    const seen = new Set();
    const candidates = [];
    if (Array.isArray(snapshotChain)) {
      for (const el of snapshotChain) {
        if (el && !seen.has(el)) {
          seen.add(el);
          candidates.push(el);
        }
      }
    }
    for (const el of collectElementChain(target)) {
      if (el && !seen.has(el)) {
        seen.add(el);
        candidates.push(el);
      }
    }
    for (const el of candidates) {
      const info = removedElementInfo.get(el);
      if (info && info.seq > focusSeq && (now - info.ts) < 120) {
        return true;
      }
    }
    return false;
  }

  function describeEl(el) {
    if (!el || !el.tagName) return 'unknown';
    const tag = el.tagName.toLowerCase();
    const id = el.id ? '#' + el.id : '';
    const role = el.getAttribute ? (el.getAttribute('role') || '') : '';
    const label = el.getAttribute ? (el.getAttribute('aria-label') || '') : '';
    return [
      tag + id,
      role ? 'role=' + role : '',
      label ? '"' + label + '"' : '',
    ]
      .filter(Boolean)
      .join(' ');
  }

  function recordSilentBlur(target, reason) {
    const now = Date.now();
    if (
      now - tracer.lastRecordAt < 15 &&
      tracer.silentReparentBlurs.length > 0
    ) {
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
    drainMutations();
    const target = e.composedPath ? e.composedPath()[0] : e.target;
    if (
      target &&
      target !== document.body &&
      target !== document.documentElement
    ) {
      tracer.lastFocused = target;
      tracer.lastFocusedChain = collectElementChain(target);
      tracer.eventSeq++;
      focusedSeqByEl.set(target, tracer.eventSeq);
    }
  }, true);

  document.addEventListener('blur', (e) => {
    if (tracer.explicitBlurDepth > 0 || e.relatedTarget !== null) return;
    const target = e.composedPath ? e.composedPath()[0] : e.target;
    if (
      !target ||
      target === document.body ||
      target === document.documentElement
    ) {
      return;
    }
    const blurChain = collectElementChain(target);
    const focusChain =
      target === tracer.lastFocused ? tracer.lastFocusedChain : [];
    const combinedChain = blurChain.concat(focusChain);
    Promise.resolve().then(() => {
      if (tracer.explicitBlurDepth > 0) return;
      drainMutations();
      const active = deepActiveElement();
      const droppedToBody = !active ||
        active === document.body ||
        active === document.documentElement;
      const detached = !target.isConnected;
      const reparented = wasRemovedSinceFocus(target, combinedChain, Date.now());
      if (detached || (droppedToBody && reparented)) {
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
        const removedAnyElement = recordRemovedElements(records);
        if (!removedAnyElement || tracer.explicitBlurDepth > 0) return;
        const prev = tracer.lastFocused;
        if (!prev) return;
        const active = deepActiveElement();
        const droppedToBody = !active ||
          active === document.body ||
          active === document.documentElement;
        if (!droppedToBody) return;
        const detached = !prev.isConnected;
        const reparented = wasRemovedSinceFocus(
          prev,
          tracer.lastFocusedChain,
          Date.now()
        );
        if (detached || reparented) {
          recordSilentBlur(
            prev,
            detached
              ? 'mutation_detached_active_element'
              : 'mutation_reparented_active_element'
          );
          tracer.lastFocused = null;
          tracer.lastFocusedChain = [];
        }
      });
      mo.observe(root, { childList: true, subtree: true });
      observers.push(mo);
    } catch (_) {}
  }

  const rootStack = document.documentElement ? [document.documentElement] : [];
  const seenRoots = new Set();
  while (rootStack.length > 0) {
    const cur = rootStack.pop();
    if (!cur || !cur.querySelectorAll) continue;
    if (!seenRoots.has(cur)) {
      seenRoots.add(cur);
      observeRoot(cur);
    }
    if (cur.shadowRoot && !seenRoots.has(cur.shadowRoot)) {
      rootStack.push(cur.shadowRoot);
    }
    for (const host of cur.querySelectorAll('flutter-view, flt-glass-pane')) {
      if (host.shadowRoot && !seenRoots.has(host.shadowRoot)) {
        rootStack.push(host.shadowRoot);
      }
    }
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
  const structuralSel = '[role], h1, h2, h3, h4, h5, h6, ul, ol, table';
  for (const el of queryAllDeep(structuralSel)) {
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
      const root =
        typeof el.getRootNode === 'function' ? el.getRootNode() : null;
      for (const id of labelledBy.split(/\s+/)) {
        const ref =
          (root && typeof root.getElementById === 'function'
            ? root.getElementById(id)
            : null) || document.getElementById(id);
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

  const excludedTags = new Set([
    'flutter-view',
    'flt-glass-pane',
    'flt-semantics-placeholder',
    'flt-semantics-host',
    'body',
    'html',
  ]);
  const excludedRoles = new Set([
    'group',
    'region',
    'application',
    'main',
    'menubar',
    'navigation',
    'banner',
    'contentinfo',
    'complementary',
    'document',
    'none',
    'presentation',
    'generic',
    'list',
    'table',
    'grid',
  ]);

  const allFocusable = [];
  const seenFocusable = new Set();
  for (const el of queryAllDeep(focusableSelector)) {
    if (seenFocusable.has(el)) continue;
    seenFocusable.add(el);
    if (el.getAttribute('aria-hidden') === 'true') continue;
    const tag = el.tagName.toLowerCase();
    if (excludedTags.has(tag)) continue;
    const role = (el.getAttribute('role') || '').trim().toLowerCase();
    if (role && excludedRoles.has(role)) continue;
    if (editingSet.has(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    if (
      r.width >= window.innerWidth * 0.7 &&
      r.height >= window.innerHeight * 0.6
    ) {
      continue;
    }
    if (r.right <= 0 || r.bottom <= 0) continue;
    if (r.x >= window.innerWidth || r.y >= window.innerHeight) continue;
    allFocusable.push(el);
  }

  const smallTargets = [];
  for (const el of allFocusable) {
    const tag = el.tagName.toLowerCase();
    if (tag === 'a' && getComputedStyle(el).display === 'inline') {
      continue;
    }
    const r = el.getBoundingClientRect();
    const roundedW = Math.round(r.width);
    const roundedH = Math.round(r.height);
    if (roundedW < 24 || roundedH < 24) {
      smallTargets.push({
        tag,
        id: el.id || '',
        role: (el.getAttribute('role') || '').toLowerCase(),
        ariaLabel: (el.getAttribute('aria-label') || el.textContent || '')
          .trim()
          .slice(0, 80),
        width: roundedW,
        height: roundedH,
      });
    }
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
    smallTargets,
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

/// Blurs the currently focused element cleanly, resets Chrome's sequential
/// focus navigation starting point to the top of `document.body`, and waits
/// two animation frames.
const String focusResetScript = r'''
(async () => {
  let el = document.activeElement;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  if (el && el !== document.body && typeof el.blur === 'function') {
    el.blur();
  }
  if (document.body && typeof document.body.focus === 'function') {
    const hadTabIndex = document.body.hasAttribute('tabindex');
    const prevTabIndex = document.body.getAttribute('tabindex');
    if (!hadTabIndex) {
      document.body.setAttribute('tabindex', '-1');
    }
    try {
      document.body.focus({ preventScroll: true });
      document.body.blur();
    } catch (_) {}
    if (!hadTabIndex) {
      document.body.removeAttribute('tabindex');
    } else if (prevTabIndex !== null) {
      document.body.setAttribute('tabindex', prevTabIndex);
    }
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

/// Records pre-focus bounding rectangles for currently visible elements across
/// light and open shadow DOM so Tab-driven focus sampling can detect elements
/// that shift or scroll when receiving focus.
const String snapshotPreFocusRectsScript = r'''
(() => {
  const map = new WeakMap();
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
  const sel =
    'flt-semantics, button, a[href], input, textarea, select, [tabindex]';
  for (const root of roots) {
    for (const el of root.querySelectorAll(sel)) {
      const r = el.getBoundingClientRect();
      map.set(el, {
        x: r.x,
        y: r.y,
        width: r.width,
        height: r.height,
        scrollX: window.scrollX || 0,
        scrollY: window.scrollY || 0,
      });
    }
  }
  window.__fwaPreFocusRects = map;
  return true;
})();
''';

/// Awaits two animation frames and inspects the currently active element after
/// a real CDP `Tab` key press, checking eligibility for WCAG 1.4.11 focus
/// contrast sampling and storing it in `window.__fwaLastTabFocused`.
const String inspectTabFocusedControlScript = r'''
(async () => {
  await new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(resolve))
  );
  let el = document.activeElement;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  if (!el || !el.isConnected) {
    window.__fwaLastTabFocused = null;
    return { valid: false, eligible: false };
  }
  const tag = (el.tagName || '').toLowerCase();
  const role = (el.getAttribute && el.getAttribute('role') || '')
    .trim()
    .toLowerCase();
  const id = el.id || '';
  const ariaLabel = (
    (el.getAttribute && el.getAttribute('aria-label')) ||
    el.textContent ||
    ''
  ).trim().replace(/\s+/g, ' ').slice(0, 80);
  const r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;
  const excludedTags = new Set([
    'body',
    'html',
    'flutter-view',
    'flt-glass-pane',
    'flt-semantics-placeholder',
    'flt-semantics-host',
  ]);
  const excludedRoles = new Set([
    'group',
    'region',
    'application',
    'main',
    'menubar',
    'navigation',
    'banner',
    'contentinfo',
    'complementary',
    'document',
    'none',
    'presentation',
    'generic',
    'list',
    'table',
    'grid',
  ]);
  const insideEditingHost = Boolean(
    el.closest && el.closest('flt-text-editing-host')
  );
  const ariaHidden =
    el.getAttribute && el.getAttribute('aria-hidden') === 'true';
  const coversViewport = Boolean(
    r && r.width >= vw * 0.7 && r.height >= vh * 0.6
  );
  const visible = Boolean(
    r && r.width >= 4 && r.height >= 4 &&
    r.right > 0 && r.bottom > 0 && r.x < vw && r.y < vh
  );
  const eligible =
    !excludedTags.has(tag) &&
    !(role && excludedRoles.has(role)) &&
    !insideEditingHost &&
    !ariaHidden &&
    !coversViewport &&
    visible;
  window.__fwaLastTabFocused = eligible ? el : null;
  const x = r ? r.x : 0;
  const y = r ? r.y : 0;
  const width = r ? r.width : 0;
  const height = r ? r.height : 0;
  const sx = window.scrollX || 0;
  const sy = window.scrollY || 0;
  const preMap = window.__fwaPreFocusRects;
  const pre =
    preMap && typeof preMap.get === 'function' ? preMap.get(el) : null;
  const shiftedOnFocus = Boolean(
    pre &&
    (Math.abs(x - pre.x) > 1.5 ||
      Math.abs(y - pre.y) > 1.5 ||
      Math.abs(width - pre.width) > 1.5 ||
      Math.abs(height - pre.height) > 1.5 ||
      Math.abs(sx - pre.scrollX) > 1.0 ||
      Math.abs(sy - pre.scrollY) > 1.0)
  );
  const targetKey = id
    ? `${tag}#${id}`
    : `${tag}|${role}|${ariaLabel}|${Math.round(x)},${Math.round(y)}`;
  return {
    valid: true,
    eligible,
    shiftedOnFocus,
    targetKey,
    tag,
    id,
    role,
    ariaLabel,
    x,
    y,
    width,
    height,
    scrollX: sx,
    scrollY: sy,
    viewportWidth: vw,
    viewportHeight: vh,
  };
})();
''';

/// Verifies `window.__fwaLastTabFocused` is no longer focused and did not shift
/// after moving focus away (via `Tab` or `.blur()`), and checks whether the
/// newly focused element overlaps the sampled [clipX]/[clipY] region.
String buildVerifyUnfocusedClipScript({
  required double beforeX,
  required double beforeY,
  required double beforeWidth,
  required double beforeHeight,
  required double beforeScrollX,
  required double beforeScrollY,
  required double clipX,
  required double clipY,
  required double clipWidth,
  required double clipHeight,
  required bool forceBlur,
}) =>
    '''
(async () => {
  const el = window.__fwaLastTabFocused || null;
  if (!el || !el.isConnected) {
    return {
      valid: false,
      shifted: false,
      stillFocused: false,
      overlapsActive: false,
    };
  }
  if ($forceBlur) {
    let cur = document.activeElement;
    while (cur && cur.shadowRoot && cur.shadowRoot.activeElement) {
      cur = cur.shadowRoot.activeElement;
    }
    if (cur && cur !== document.body && typeof cur.blur === 'function') {
      cur.blur();
    }
    if (typeof el.blur === 'function') {
      el.blur();
    }
  }
  await new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(resolve))
  );
  let active = document.activeElement;
  while (active && active.shadowRoot && active.shadowRoot.activeElement) {
    active = active.shadowRoot.activeElement;
  }
  const stillFocused = active === el || el.contains(active);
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
  let overlapsActive = false;
  if (
    active &&
    active !== document.body &&
    active !== el &&
    active.getBoundingClientRect
  ) {
    const ar = active.getBoundingClientRect();
    const pad = 4;
    overlapsActive =
      ar.right + sx + pad > ($clipX) &&
      ar.left + sx - pad < ($clipX) + ($clipWidth) &&
      ar.bottom + sy + pad > ($clipY) &&
      ar.top + sy - pad < ($clipY) + ($clipHeight);
  }
  return { valid: true, shifted, stillFocused, overlapsActive };
})();
''';
