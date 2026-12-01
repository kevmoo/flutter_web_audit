---
name: flutter-web-audit
description: >-
  Audits deployed Flutter Web and WebAssembly applications using a cheap-first
  four-tier funnel covering static artifact and Wasm binary inspection, targeted
  Chrome CDP runtime and accessibility checks, white-box size and CPU profiling,
  and owner-split synthesis. Use when auditing a live Flutter web URL,
  diagnosing Wasm bundle bloat, HTTP caching headers, renderer fallback, or
  Flutter web accessibility, or separating app fixes from upstream Flutter or
  Dart issues. Don't use for native Android, iOS, or desktop Flutter apps, or
  non-Flutter websites.
---

# Flutter Web Audit

Run the cheapest deterministic checks first and escalate to Chrome or local
builds only when the previous tier leaves an open question.

## Tier 0: Static Audit (Run First, < 5s, 0 Chrome)

Install once if `flutter_web_audit` is not already on `PATH`:

```sh
dart install 'flutter_web_audit@{git: https://github.com/kevmoo/flutter_web_audit}'
```

Run Tier 0 before launching any browser or spawning subagents:

```sh
flutter_web_audit static --json <url>
```

Useful flags: `--allow-private-ips` (localhost/private staging),
`--content-hash` (enforce strict `--web-content-hash` checks when not
auto-detected), `--no-wasm` (JS-only deployments), and `--timeout <seconds>`.

Read the compact JSON output (`needs_tier1_wrapper_resolution`, `wrapper_kind`,
`findings`, `payload_sizes`, `wasm_inspection`, `font_audit`, `source_maps`,
`summary`). Exit codes: `0` (no `fail` findings), `1` (`fail` finding or fatal
error), `64` (invalid usage).

Tier 0 already covers wrapper/iframe/Rocket Loader detection, HTTP caching and
COOP/COEP headers, Brotli vs. decoded payload sizes, Wasm binary inspection
(WasmGC features, unstripped `name` section, embedded base64 TTFs, inline SVG
paths, eager grammar clusters), `FontManifest.json`, and `sourceMappingURL`
exposure. Stop here when those answer the user's question.

## Tier 1: Live Runtime & Accessibility (Chrome CDP)

Escalate to Chrome CDP only when `needs_tier1_wrapper_resolution` is `true`
(JS-hydrated SPA or wrapper iframe) or when live runtime checks are needed:

- **Boot & renderer**: measure real startup timeline and active renderer
  (`skwasm` vs. `canvaskit`, multi-threaded vs. single-threaded fallback).
- **Accessibility**: activate `<flt-semantics-placeholder>` before inspecting
  the ARIA/accessibility tree for missing labels, roles, or focus traps.
- **Text input & IME**: verify `<flt-text-editing-host>` geometry and focus
  alignment during text editing.

> [!NOTE]
>
> Headless Chrome renders with software SwiftShader. Never cite headless frame
> times or FPS as hardware GPU performance.

## Tier 2: White-Box Source Only

Run only when local Flutter source is available, triggering only the sub-pass
indicated by Tier 0 or Tier 1 findings:

- **Bundle size attribution**: run
  `flutter build web --wasm --source-maps --no-strip-wasm` and inspect output in
  Dart DevTools App Size.
- **Assets & build hooks**: subset or defer fonts, compress images/SVGs, or
  lazy-load heavy grammars/locales flagged by `wasm_inspection` or `font_audit`.
- **CPU & frame profiling**: use
  [flutter_web_perf](https://github.com/kevmoo/flutter_web_perf) for V8 CPU
  profiles and Perfetto trace analysis.

## Tier 3: Owner-Split Synthesis

Avoid premature multi-worker fan-out; complete Tier 0 (and targeted Tier 1 when
required) in one pass before delegating deep Tier 2 dives.

Group final findings cleanly into two sections matching Tier 0 `owner` values:

1. **App-Actionable Wins (`owner: "app"`)**: rank by KB saved, ms saved, or WCAG
   impact, with concrete fixes.
2. **Platform Rough Edges (`owner: "platform"`)**: deduplicate against existing
   `flutter/flutter` and `dart-lang/sdk` issues (citing `upstream_issue` when
   present) rather than blaming application code.
