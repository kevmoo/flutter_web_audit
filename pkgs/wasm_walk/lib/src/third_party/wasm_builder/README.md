Vendored copy of `pkg/wasm_builder` from `dart-lang/sdk` at commit
`7624dc478a1cdb975f6d81eb1ec6b033495aa984`.

## Local Modifications

- `src/ir/function.dart`: Changed `DefinedFunction.body` from
  `late final Instructions body;` to `late Instructions body;` so post-compile
  instrumentation can replace a function's `Instructions` body in-place while
  preserving `DefinedFunction` object identity across `Call`, `RefFunc`,
  `FunctionExport`, `Module.start`, and `ElementSection` dispatch tables.
