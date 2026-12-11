`flutter_web_perf` is a command-line tool designed to automate compiling,
serving, and profiling Flutter Web applications. By bridging high-level Flutter
source code, Perfetto CPU traces, and raw WebAssembly Text (WAT) execution data,
it symbolicates hotspots and generates a side-by-side optimized vs. unoptimized
disassembly visualization report.

## Key Features

- **Dynamic Tracing & Profiling**: Automates hermetic Chrome DevTools Protocol
  (CDP) interaction to capture high-resolution traces and CPU profiles.
- **Precise Method Symbolication**: Resolves source map inline offset deviations
  dynamically to locate exact class/mixin method header signatures in your code.
- **Side-by-Side Wasm Comparative Analysis**: Extracts and displays the raw Wasm
  instructions for hotspots before and after Binaryen optimization passes.
- **Clipboard Integration**: Copy precise comparative markdown code blocks with
  a single click directly to another agent or tool.
- **HTML Visualizer**: Renders a dark-mode performance dashboard detailing Frame
  Health, time breakdowns, and hot functions.

## Quickstart Guide

### 1. Installation

Install directly from Git with `dart install`:

```sh
dart install 'flutter_web_perf@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/flutter_web_perf}}'
```

Or run from a local checkout of `flutter_web_tools`:

```sh
dart pub get
cd pkgs/flutter_web_perf
dart bin/flutter_web_perf.dart -t wasm -d /path/to/your/flutter_app
```

### 2. CLI Options & Parameters

- **`-t, --target`**: The compile target for the web app. Allowed: `js`, `wasm`
  (Defaults to `wasm`).
- **`-d, --app-dir`**: The path to the Flutter application directory to profile
  (Defaults to `../../tool/perf_sample_app`).
- **`-q, --query`**: Optional URL query string to append when loading the app in
  Chrome (e.g. `mode=skwasm&stress=heavy`).
- **`-o, --output-dir`**: Output directory for `trace.json`, `profile.json`,
  `main.wat`, and `report.html` (Defaults to `out`).
- **`-a, --analyze-only`**: Skip building and running Chrome; re-analyze
  existing `trace.json` and `profile.json` in `--output-dir` in ~2 seconds.
- **`--analyze-hotspot`**: Provide the 1-based rank of the hot function to
  deeply analyze using side-by-side Wasm disassembly (`main.wat` vs.
  `main.unopt.wat`).

## Package Documentation

- **[Agent & Workflow Guide](AGENTS.md)**: Step-by-step profiling workflow, fast
  2-second offline `-a` re-analysis loop, side-by-side WAT disassembly
  (`--analyze-hotspot`), and symbolication invariants.
- **[Architecture Guide](docs/architecture.md)**: Component design, CDP
  controls, strongly-typed models, and developer learnings.
