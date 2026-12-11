// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright
//       notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//     * Neither the name of Google LLC nor the names of its contributors may
//       be used to endorse or promote products derived from this software
//       without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:wasm_walk/src/third_party/wasm_builder/wasm_builder.dart' as w;
import 'package:wasm_walk/wasm_walk.dart';

Uint8List _serializeModule(w.Module module) {
  final s = w.Serializer();
  module.serialize(s);
  return s.data;
}

/// Validates [rawBytes] and [instBytes] with V8 (`node`), instantiates
/// [instBytes], invokes [exportCallJs], and returns the JSON output.
Future<Map<String, Object?>> _validateAndRunInNode(
  Directory tempDir,
  String name,
  Uint8List rawBytes,
  Uint8List instBytes,
  String exportCallJs,
) async {
  final rawPath = p.join(tempDir.path, '${name}_raw.wasm');
  final instPath = p.join(tempDir.path, '${name}_inst.wasm');
  final scriptPath = p.join(tempDir.path, '${name}_run.mjs');
  File(rawPath).writeAsBytesSync(rawBytes);
  File(instPath).writeAsBytesSync(instBytes);
  File(scriptPath).writeAsStringSync('''
import fs from 'node:fs';

const rawBytes = fs.readFileSync(${jsonEncode(rawPath)});
const instBytes = fs.readFileSync(${jsonEncode(instPath)});
if (!WebAssembly.validate(rawBytes)) {
  throw new Error('Raw Wasm failed WebAssembly.validate');
}
if (!WebAssembly.validate(instBytes)) {
  throw new Error('Instrumented Wasm failed WebAssembly.validate');
}
const { instance } = await WebAssembly.instantiate(instBytes, {});
const cov = new Uint8Array(instance.exports.__cov.buffer);
const result = (() => { $exportCallJs })();
let hitCount = 0;
for (let i = 0; i < cov.length; i++) {
  if (cov[i] !== 0) hitCount++;
}
console.log(JSON.stringify({ result, hitCount }));
''');

  final proc = await Process.run('node', [scriptPath]);
  expect(
    proc.exitCode,
    0,
    reason: 'Node failed for $name:\n${proc.stdout}\n${proc.stderr}',
  );
  return jsonDecode((proc.stdout as String).trim()) as Map<String, Object?>;
}

/// Builds a Wasm module exercising tail calls (`return_call`,
/// `return_call_indirect`, `return_call_ref`), bulk table ops (`table.init`,
/// `elem.drop`, `table.copy`, `table.grow`), WasmGC array element/data ops
/// (`array.new_elem`, `array.init_data`, `array.init_elem`), bulk memory ops
/// (`memory.init`, `data.drop`, `memory.copy`), and passive/declarative
/// element segments (`0x01`, `0x03`, `0x05`, `0x07`).
Uint8List _buildTailCallBulkAndGcModule() {
  final builder = w.ModuleBuilder('tail_bulk_gc', null);
  final mem0 = builder.memories.define(false, 1, 2);
  final mem1 = builder.memories.define(false, 1, 2);

  final i32ArrayType = builder.types.defineArray(
    'i32_arr',
    elementType: w.FieldType(w.NumType.i32, mutable: true),
  );
  final fnRefArrayType = builder.types.defineArray(
    'fn_arr',
    elementType: w.FieldType(
      const w.RefType.func(nullable: true),
      mutable: true,
    ),
  );

  final unaryFnType = builder.types.defineFunction(
    const [w.NumType.i32],
    const [w.NumType.i32],
  );
  final nullaryFnType = builder.types.defineFunction(
    const <w.ValueType>[],
    const [w.NumType.i32],
  );

  final table0 = builder.tables.define(
    const w.RefType.func(nullable: true),
    4,
    8,
  );
  final table1 = builder.tables.define(
    const w.RefType.func(nullable: true),
    4,
    8,
  );

  builder.dataSegments.define(Uint8List.fromList([10, 0, 0, 0, 20, 0, 0, 0]));

  final addOneBuilder = builder.functions.define(unaryFnType, 'addOne');
  addOneBuilder.body
    ..local_get(addOneBuilder.locals.first)
    ..i32_const(1)
    ..i32_add()
    ..end();
  final addOne = addOneBuilder.build();

  final tailDirectBuilder = builder.functions.define(unaryFnType, 'tailDirect');
  tailDirectBuilder.body
    ..i32_const(0)
    ..end();
  final tailDirect = tailDirectBuilder.build();

  final tailIndirectBuilder = builder.functions.define(
    unaryFnType,
    'tailIndirect',
  );
  tailIndirectBuilder.body
    ..i32_const(0)
    ..end();
  final tailIndirect = tailIndirectBuilder.build();

  final tailRefBuilder = builder.functions.define(unaryFnType, 'tailRef');
  tailRefBuilder.body
    ..i32_const(0)
    ..end();
  final tailRef = tailRefBuilder.build();

  final driverBuilder = builder.functions.define(nullaryFnType, 'runAll');
  final fnArrayLocal = driverBuilder.body.addLocal(
    w.RefType.def(fnRefArrayType, nullable: false),
  );
  final i32ArrayLocal = driverBuilder.body.addLocal(
    w.RefType.def(i32ArrayType, nullable: false),
  );
  // Keep dummy defaults valid before builder.build() collects used DefTypes.
  driverBuilder.body
    ..i32_const(0)
    ..end();
  final driver = driverBuilder.build();

  builder.exports.export('runAll', driver);

  final module = builder.build();
  final passiveBytes = module.dataSegments.defined.single;

  // Populate passive & declarative element segments (0x01, 0x03, 0x05, 0x07).
  module.elements.segments
    ..clear()
    ..add(w.PassiveFunctionElementSegment([addOne, tailDirect]))
    ..add(w.DeclarativeElementSegment(const []))
    ..add(
      w.PassiveExpressionElementSegment(const w.RefType.func(nullable: true), [
        [w.RefFunc(addOne), const w.End()],
      ]),
    )
    ..add(
      w.DeclarativeExpressionElementSegment(
        const w.RefType.func(nullable: true),
        [
          [w.RefFunc(tailRef), const w.End()],
        ],
      ),
    );

  // Fill instruction bodies directly with IR nodes for the new opcodes.
  tailDirect.body = w.Instructions(
    tailDirect.body.locals,
    const {},
    [
      w.LocalGet(tailDirect.body.locals.first),
      w.ReturnCall(addOne),
      const w.End(),
    ],
    null,
    const [],
    null,
  );

  tailIndirect.body = w.Instructions(
    tailIndirect.body.locals,
    const {},
    [
      w.LocalGet(tailIndirect.body.locals.first),
      w.I32Const(0),
      w.ReturnCallIndirect(unaryFnType, table1),
      const w.End(),
    ],
    null,
    const [],
    null,
  );

  tailRef.body = w.Instructions(
    tailRef.body.locals,
    const {},
    [
      w.LocalGet(tailRef.body.locals.first),
      w.RefFunc(addOne),
      w.ReturnCallRef(unaryFnType),
      const w.End(),
    ],
    null,
    const [],
    null,
  );

  driver.body = w.Instructions(
    [fnArrayLocal, i32ArrayLocal],
    const {},
    [
      // Bulk table ops: table.grow, table.init, table.copy, elem.drop.
      w.RefNull(w.HeapType.func),
      w.I32Const(1),
      w.TableGrow(table0),
      const w.Drop(),
      w.I32Const(0),
      w.I32Const(0),
      w.I32Const(1),
      w.TableInit(0, table0),
      w.I32Const(0),
      w.I32Const(0),
      w.I32Const(1),
      w.TableCopy(destTable: table1, sourceTable: table0),

      // WasmGC array element ops: array.new_elem + array.init_elem + elem.drop.
      w.I32Const(0),
      w.I32Const(1),
      w.ArrayNewElem(fnRefArrayType, 2),
      w.LocalSet(fnArrayLocal),
      w.LocalGet(fnArrayLocal),
      w.I32Const(0),
      w.I32Const(0),
      w.I32Const(1),
      w.ArrayInitElem(fnRefArrayType, 0),
      w.ElemDrop(0),
      w.ElemDrop(2),

      // WasmGC array.init_data + bulk memory ops (init, copy, drop).
      w.I32Const(2),
      w.ArrayNewDefault(i32ArrayType),
      w.LocalTee(i32ArrayLocal),
      w.I32Const(0),
      w.I32Const(0),
      w.I32Const(2),
      w.ArrayInitData(i32ArrayType, passiveBytes),
      w.I32Const(0),
      w.I32Const(0),
      w.I32Const(8),
      w.MemoryInit(passiveBytes, mem0),
      w.DataDrop(passiveBytes),
      w.I32Const(16),
      w.I32Const(0),
      w.I32Const(8),
      w.MemoryCopy(destMemory: mem1, sourceMemory: mem0),

      // Combine results from tailDirect(4), tailIndirect(9), tailRef(19),
      // i32Array[1] (20), and mem1 i32@16 (10): 5 + 10 + 20 + 20 + 10 = 65!
      w.I32Const(4),
      w.Call(tailDirect),
      w.I32Const(9),
      w.Call(tailIndirect),
      const w.I32Add(),
      w.I32Const(19),
      w.Call(tailRef),
      const w.I32Add(),
      w.LocalGet(i32ArrayLocal),
      w.I32Const(1),
      w.ArrayGet(i32ArrayType),
      const w.I32Add(),
      w.I32Const(16),
      w.I32Load(w.MemoryOffsetAlign(mem1, offset: 0, align: 2)),
      const w.I32Add(),
      const w.End(),
    ],
    null,
    const [],
    null,
  );

  return _serializeModule(module);
}

/// Builds a Wasm module exercising all 22 `0xFD` SIMD memory & lane load/store
/// opcodes plus a `v128.const` global initializer.
Uint8List _buildAllSimdMemoryOpcodesModule() {
  final builder = w.ModuleBuilder('simd_mem_all', null);
  final mem = builder.memories.define(false, 1, 1);

  final v128GlobalBuilder = builder.globals.define(
    w.GlobalType(w.NumType.v128, mutable: false),
  );
  v128GlobalBuilder.initializer
    ..v128_const(
      Uint8List.fromList([
        1, 2, 3, 4, 5, 6, 7, 8, //
        9, 10, 11, 12, 13, 14, 15, 16,
      ]),
    )
    ..end();
  final v128GlobalIr = v128GlobalBuilder.build();

  final fnType = builder.types.defineFunction(const <w.ValueType>[], const [
    w.NumType.i32,
  ]);
  final fnBuilder = builder.functions.define(fnType, 'exerciseSimdMemory');
  fnBuilder.body
    ..i32_const(0)
    ..end();
  final fn = fnBuilder.build();
  builder.exports.export('exerciseSimdMemory', fn);

  final module = builder.build();
  final vLocal = w.Local(0, w.NumType.v128);

  w.MemoryOffsetAlign memArg(int offset, int align) =>
      w.MemoryOffsetAlign(mem, offset: offset, align: align);

  final simdLoads = <w.V128Instruction>[
    w.V128Instruction.v128Load,
    w.V128Instruction.v128Load8x8S,
    w.V128Instruction.v128Load8x8U,
    w.V128Instruction.v128Load16x4S,
    w.V128Instruction.v128Load16x4U,
    w.V128Instruction.v128Load32x2S,
    w.V128Instruction.v128Load32x2U,
    w.V128Instruction.v128Load8Splat,
    w.V128Instruction.v128Load16Splat,
    w.V128Instruction.v128Load32Splat,
    w.V128Instruction.v128Load64Splat,
    w.V128Instruction.v128Load32Zero,
    w.V128Instruction.v128Load64Zero,
  ];

  final body = <w.Instruction>[
    // Store global v128.const at offset 0 via v128.store (0x0B).
    w.I32Const(0),
    w.GlobalGet(v128GlobalIr),
    w.SimdMemoryInstruction(w.V128Instruction.v128Store, memArg(0, 0)),
  ];

  // Execute all 13 non-lane SIMD loads and xor them into vLocal.
  for (final loadDef in simdLoads) {
    body
      ..add(w.I32Const(0))
      ..add(w.SimdMemoryInstruction(loadDef, memArg(0, 0)))
      ..add(w.LocalGet(vLocal))
      ..add(w.V128Instruction.v128Xor)
      ..add(w.LocalSet(vLocal));
  }

  // Execute all 4 SIMD lane loads (0x54..0x57).
  final laneLoads = <(w.V128Instruction, int)>[
    (w.V128Instruction.v128Load8Lane, 3),
    (w.V128Instruction.v128Load16Lane, 2),
    (w.V128Instruction.v128Load32Lane, 1),
    (w.V128Instruction.v128Load64Lane, 0),
  ];
  for (final (def, lane) in laneLoads) {
    body
      ..add(w.I32Const(0))
      ..add(w.LocalGet(vLocal))
      ..add(w.SimdMemoryLaneInstruction(def, memArg(0, 0), lane))
      ..add(w.LocalSet(vLocal));
  }

  // Execute all 4 SIMD lane stores (0x58..0x5B) to offset 64.
  final laneStores = <(w.V128Instruction, int, int)>[
    (w.V128Instruction.v128Store8Lane, 0, 64),
    (w.V128Instruction.v128Store16Lane, 1, 68),
    (w.V128Instruction.v128Store32Lane, 2, 72),
    (w.V128Instruction.v128Store64Lane, 1, 80),
  ];
  for (final (def, lane, offset) in laneStores) {
    body
      ..add(w.I32Const(offset))
      ..add(w.LocalGet(vLocal))
      ..add(w.SimdMemoryLaneInstruction(def, memArg(0, 0), lane));
  }

  // Read back byte at 0 (which is 1 from v128Global) + 41 = 42.
  body
    ..add(w.I32Const(0))
    ..add(w.I32Load8U(memArg(0, 0)))
    ..add(w.I32Const(41))
    ..add(const w.I32Add())
    ..add(const w.End());

  fn.body = w.Instructions([vLocal], const {}, body, null, const [], null);
  return _serializeModule(module);
}

/// Builds a valid Wasm 1.0 binary that contains an active `DataSection` (id 11)
/// WITHOUT a `DataCountSection` (id 12).
Uint8List _buildActiveDataWithoutDataCountWasm() => Uint8List.fromList([
  // Magic + version
  0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
  // Type section (1): 1 type () -> (i32)
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F,
  // Function section (3): 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory section (5): 1 memory min=1
  0x05, 0x03, 0x01, 0x00, 0x01,
  // Export section (7): export "readByte" func 0
  0x07, 0x0C, 0x01, 0x08, 0x72, 0x65, 0x61, 0x64, 0x42, 0x79, 0x74, 0x65, 0x00,
  0x00,
  // Code section (10): i32.const 0; i32.load8_u align=0 offset=0; end
  0x0A, 0x09, 0x01, 0x07, 0x00, 0x41, 0x00, 0x2D, 0x00, 0x00, 0x0B,
  // Data section (11) with NO DataCountSection (12): active mem 0 @ 0 = [77]
  0x0B, 0x07, 0x01, 0x00, 0x41, 0x00, 0x0B, 0x01, 0x4D,
]);

void main() {
  group('WebAssembly opcode, element, and data deserialization coverage', () {
    test(
      'instruments and executes tail calls, bulk memory/table ops, WasmGC '
      'array element/data ops, and passive/declarative element segments',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_opcodes_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final rawBytes = _buildTailCallBulkAndGcModule();
        final inst = instrumentWasmBytes(rawBytes);

        // Verify printAsWat also handles all new instructions & element kinds.
        final wat = w.Module.deserialize(
          w.Deserializer(inst.wasmBytes),
        ).printAsWat();
        expect(wat, contains('return_call'));
        expect(wat, contains('table.init'));
        expect(wat, contains('array.new_elem'));
        expect(wat, contains('memory.copy'));

        final out = await _validateAndRunInNode(
          tempDir,
          'tail_bulk_gc',
          rawBytes,
          inst.wasmBytes,
          'return instance.exports.runAll();',
        );
        expect(out['result'], 65);
        expect(out['hitCount'], 5);
      },
    );

    test('instruments and executes all 22 0xFD SIMD memory and lane load/store '
        'opcodes plus v128.const global initializers', () async {
      final tempDir = Directory.systemTemp.createTempSync('wasm_simd_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final rawBytes = _buildAllSimdMemoryOpcodesModule();
      final inst = instrumentWasmBytes(rawBytes);

      final wat = w.Module.deserialize(
        w.Deserializer(inst.wasmBytes),
      ).printAsWat();
      expect(wat, contains('v128.load'));
      expect(wat, contains('v128.store64_lane'));

      final out = await _validateAndRunInNode(
        tempDir,
        'simd_mem',
        rawBytes,
        inst.wasmBytes,
        'return instance.exports.exerciseSimdMemory();',
      );
      expect(out['result'], 42);
      expect(out['hitCount'], 1);
    });

    test(
      'instruments modules with an active DataSection and no DataCountSection',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('wasm_datacount_');
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final rawBytes = _buildActiveDataWithoutDataCountWasm();
        final inst = instrumentWasmBytes(rawBytes);

        final out = await _validateAndRunInNode(
          tempDir,
          'no_datacount',
          rawBytes,
          inst.wasmBytes,
          'return instance.exports.readByte();',
        );
        expect(out['result'], 77);
        expect(out['hitCount'], 1);
      },
    );

    test('throws FormatException (CLI exit code 65) on truncated preamble or '
        'unsupported 0xFE threads/atomics instructions', () async {
      final tempDir = Directory.systemTemp.createTempSync('wasm_invalid_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      // 1. Truncated preamble (< 8 bytes).
      final truncatedPath = p.join(tempDir.path, 'short.wasm');
      File(truncatedPath).writeAsBytesSync(const [0x00, 0x61, 0x73]);
      final err = StringBuffer();
      expect(
        await runWasmWalkCli(
          ['instrument', '-i', truncatedPath, '-o', '${truncatedPath}_out'],
          out: StringBuffer(),
          err: err,
        ),
        65,
      );
      expect(err.toString(), contains('Invalid Wasm preamble'));

      // 2. Module containing 0xFE 0x00 (memory.atomic.notify).
      final atomicBytes = Uint8List.fromList([
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, //
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        0x03, 0x02, 0x01, 0x00,
        0x0A, 0x07, 0x01, 0x05, 0x00, 0xFE, 0x00, 0x00, 0x0B,
      ]);
      final atomicPath = p.join(tempDir.path, 'atomic.wasm');
      File(atomicPath).writeAsBytesSync(atomicBytes);
      err.clear();
      expect(
        await runWasmWalkCli(
          ['instrument', '-i', atomicPath, '-o', '${atomicPath}_out'],
          out: StringBuffer(),
          err: err,
        ),
        65,
      );
      expect(err.toString(), contains('threads/atomics'));
    });
  });
}
