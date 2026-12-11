Dart CLI tools and agent skill for auditing, profiling, and analyzing Flutter
Web and WebAssembly (`--wasm`) applications.

## Packages

| Package                                       | Description                                                                                                                                                                                    | Install                                                                                                                    |
| :-------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- |
| [`flutter_web_audit`](pkgs/flutter_web_audit) | Tier 0 static HTTP/caching/Wasm binary auditor, Tier 1 headless Chrome CDP runtime & accessibility probe, and Firebase Hosting `--web-content-hash` config tool.                               | `dart install 'flutter_web_audit@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/flutter_web_audit}}'` |
| [`flutter_web_perf`](pkgs/flutter_web_perf)   | Tier 2 local build/serve/CDP profiler for Perfetto traces, symbolicated V8 CPU profiles, and side-by-side optimized vs. unoptimized WAT disassembly.                                           | `dart install 'flutter_web_perf@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/flutter_web_perf}}'`   |
| [`wasm_walk`](pkgs/wasm_walk)                 | Tier 2 post-compile WasmGC binary instrumentor, interactive epoch walk server, and zero-hit Dart DevTools App Size treemap exporter (works on Flutter Web and standalone `dart compile wasm`). | `dart install 'wasm_walk@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/wasm_walk}}'`                 |

## Agent Skill

This repository bundles the reusable AI agent skill at
[skills/flutter-web-audit/SKILL.md](skills/flutter-web-audit/SKILL.md), teaching
a cheap-first 4-tier audit funnel across all three CLIs:

1. **Tier 0 (`flutter_web_audit static`)**: `< 5s`, browser-free HTTP caching,
   header, payload size, font, source-map, and pure-Dart Wasm binary inspection.
2. **Tier 1 (`flutter_web_audit probe` / `audit`)**: headless Chrome CDP boot
   timing, two-launch warm disk-cache reload, renderer fingerprinting, and
   accessibility/IME checks.
3. **Tier 2 (`wasm_walk` / `flutter_web_perf`)**: white-box post-compile WasmGC
   coverage walks for unexplained `Code`-section bloat and V8 CPU / Perfetto
   frame attribution.
4. **Tier 3**: owner-split synthesis separating app-actionable wins from
   upstream Flutter/Dart platform rough edges.

## Local Development

This repository is a pure-Dart pub workspace covering `pkgs/*`. Sample Flutter
apps and empirical harnesses live under `tool/` outside the root `workspace:` so
plain `dart pub get` and `dart test` require no Flutter SDK:

```sh
dart pub get
dart analyze --fatal-infos pkgs/flutter_web_audit pkgs/flutter_web_perf pkgs/wasm_walk
(cd pkgs/flutter_web_audit && dart test -p vm)
(cd pkgs/flutter_web_perf && dart test -p vm --exclude-tags e2e)
(cd pkgs/wasm_walk && dart test -p vm --timeout 30s)
```

Empirical harnesses under `tool/`:

- `tool/content_hash_check/`: browser-caching simulator and live Firebase
  Hosting emulator harness (`tool/sample_app/`, `tool/sample_pkg/`).
- `tool/perf_sample_app/`: Flutter sample app (`bouncy_demo`) used by
  `flutter_web_perf` E2E tests.
