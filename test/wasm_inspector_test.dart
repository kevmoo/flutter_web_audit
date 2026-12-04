import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_web_audit/src/wasm_inspector.dart';
import 'package:test/test.dart';

void main() {
  group('WasmInspector header and section framing', () {
    test('parses minimal valid header-only module', () {
      final result = WasmInspector.inspect(_wasmHeader());

      expect(result.valid, isTrue);
      expect(result.totalBytes, 8);
      expect(result.error, isNull);
      expect(result.sectionBytes, isEmpty);
      expect(result.usesJsStringBuiltins, isFalse);
      expect(result.usesJsTagExceptionHandling, isFalse);
      expect(result.unstrippedNameSectionBytes, 0);
      expect(result.sourceMappingUrl, isNull);
      expect(result.stringBloat.importedStringCount, 0);
      expect(result.stringBloat.topSamples, isEmpty);
    });

    test('records exact section byte sizes across all standard and custom '
        'sections', () {
      final sections = <List<int>>[
        _section(1, <int>[0x00]), // Type
        _section(2, <int>[0x00]), // Import
        _section(3, <int>[0x00]), // Function
        _section(4, <int>[0x00]), // Table
        _section(5, <int>[0x00]), // Memory
        _section(13, <int>[0x00]), // Tag
        _section(6, <int>[0x00]), // Global
        _section(7, <int>[0x00]), // Export
        _section(8, <int>[0x00]), // Start
        _section(9, <int>[0x00]), // Element
        _section(12, <int>[0x00]), // DataCount
        _section(10, <int>[0x01, 0x02, 0x00, 0x0B]), // Code (unparsed)
        _section(11, <int>[0x00]), // Data
        _customSection('name', <int>[0x01, 0x02, 0x03, 0x04]),
        _customSection('sourceMappingURL', _encodeName('main.dart.wasm.map')),
        _customSection('producers', <int>[0x00]),
      ];
      final bytes = _buildModule(sections);
      final result = WasmInspector.inspect(bytes);

      expect(result.valid, isTrue);
      expect(result.totalBytes, bytes.length);
      expect(result.sectionBytes, containsPair('Type', 1));
      expect(result.sectionBytes, containsPair('Import', 1));
      expect(result.sectionBytes, containsPair('Function', 1));
      expect(result.sectionBytes, containsPair('Table', 1));
      expect(result.sectionBytes, containsPair('Memory', 1));
      expect(result.sectionBytes, containsPair('Tag', 1));
      expect(result.sectionBytes, containsPair('Global', 1));
      expect(result.sectionBytes, containsPair('Export', 1));
      expect(result.sectionBytes, containsPair('Start', 1));
      expect(result.sectionBytes, containsPair('Element', 1));
      expect(result.sectionBytes, containsPair('DataCount', 1));
      expect(result.sectionBytes, containsPair('Code', 4));
      expect(result.sectionBytes, containsPair('Data', 1));
      expect(result.sectionBytes, containsPair('Custom(name)', 9));
      expect(result.unstrippedNameSectionBytes, 9);
      expect(result.sectionBytes, containsPair('Custom(sourceMappingURL)', 36));
      expect(result.sourceMappingUrl, 'main.dart.wasm.map');
      expect(result.sectionBytes, containsPair('Custom(producers)', 11));
    });

    test('aggregates unsafe and excess custom section names into '
        'Custom(other)', () {
      final sections = <List<int>>[
        for (var i = 0; i < 10; i++) _customSection('custom_$i', <int>[0x00]),
        _customSection('weird name/with spaces)', <int>[0x01, 0x02]),
      ];
      final result = WasmInspector.inspect(_buildModule(sections));

      expect(result.valid, isTrue);
      expect(result.sectionBytes, containsPair('Custom(custom_0)', isNotNull));
      expect(result.sectionBytes, containsPair('Custom(custom_7)', isNotNull));
      expect(result.sectionBytes, isNot(contains('Custom(custom_8)')));
      expect(
        result.sectionBytes,
        containsPair('Custom(other)', greaterThan(0)),
      );
    });

    test('handles non-zero-offset Uint8List views safely', () {
      final module = _buildModule(<List<int>>[
        _customSection('sourceMappingURL', _encodeName('app.wasm.map')),
      ]);
      final padded = Uint8List(module.length + 16)
        ..setRange(16, 16 + module.length, module);
      final view = Uint8List.sublistView(padded, 16);

      final result = WasmInspector.inspect(view);
      expect(result.valid, isTrue);
      expect(result.totalBytes, module.length);
      expect(result.sourceMappingUrl, 'app.wasm.map');
    });
  });

  group('WasmInspector WasmGC Import section framing', () {
    test('parses all import kinds including WasmGC 0x63/0x64 + s33 heaptype, '
        'memory64, shared limits, and Tag 0x04 without losing alignment', () {
      final imports = <List<int>>[
        // 0x00 func: wasm:js-string builtin
        _importEntry('wasm:js-string', 'fromCharCode', <int>[
          0x00,
          ..._encodeU32(3),
        ]),
        // 0x01 table: ref null (concrete typeidx 300 as multi-byte s33) + max
        _importEntry('env', 'gc_table_concrete', <int>[
          0x01,
          0x63,
          ..._encodeS33(300),
          0x01, // hasMax
          ..._encodeU32(10),
          ..._encodeU32(100),
        ]),
        // 0x01 table: ref (non-null abstract extern = -17) + table64 limits
        _importEntry('env', 'gc_table_64', <int>[
          0x01,
          0x64,
          ..._encodeS33(-17),
          0x05, // hasMax + memory64
          ..._encodeU64(1),
          ..._encodeU64(0x100000000),
        ]),
        // 0x01 table: 1-byte abstract funcref + min-only limits
        _importEntry('env', 'funcref_table', <int>[
          0x01,
          0x70,
          0x00,
          ..._encodeU32(4),
        ]),
        // 0x02 memory: shared + memory64 + max (flags = 0x07)
        _importEntry('env', 'shared_mem64', <int>[
          0x02,
          0x07,
          ..._encodeU64(2),
          ..._encodeU64(64),
        ]),
        // 0x02 memory: 32-bit min-only
        _importEntry('env', 'mem32', <int>[0x02, 0x00, ..._encodeU32(1)]),
        // 0x03 global: WasmGC (ref extern) importedStringConstant (module "")
        _importEntry('', 'hello_from_dart2wasm', <int>[
          0x03,
          0x64,
          ..._encodeS33(-17), // extern
          0x00, // immutable
        ]),
        // 0x03 global: WasmGC (ref null typeidx=1024), mutable
        _importEntry('dart', 'gc_global', <int>[
          0x03,
          0x63,
          ..._encodeS33(1024),
          0x01, // mutable
        ]),
        // 0x03 global: 1-byte i32 numtype + 1-byte v128 + 1-byte anyref
        _importEntry('env', 'g_i32', <int>[0x03, 0x7F, 0x00]),
        _importEntry('env', 'g_v128', <int>[0x03, 0x7B, 0x01]),
        _importEntry('env', 'g_anyref', <int>[0x03, 0x6E, 0x00]),
        // 0x04 tag: WebAssembly.JSTag
        _importEntry('WebAssembly', 'JSTag', <int>[
          0x04,
          0x00, // attribute
          ..._encodeU32(7),
        ]),
        // Final imported string constant AFTER Tag to prove zero drift
        _importEntry('', 'tail_string_constant', <int>[0x03, 0x6F, 0x00]),
      ];

      final bytes = _buildModule(<List<int>>[_importSection(imports)]);
      final result = WasmInspector.inspect(bytes);

      expect(result.valid, isTrue, reason: result.error);
      expect(result.usesJsStringBuiltins, isTrue);
      expect(result.usesJsTagExceptionHandling, isTrue);
      expect(result.stringBloat.importedStringCount, 2);
      expect(
        result.stringBloat.importedStringBytes,
        'hello_from_dart2wasm'.length + 'tail_string_constant'.length,
      );
    });

    test('handles invalid UTF-8 bytes in imported strings via '
        'allowMalformed', () {
      final rawImport = <int>[
        ..._encodeU32(0), // module ""
        ..._encodeU32(4),
        0xFF, 0xFE, 0x41, 0x42, // invalid UTF-8 sequence
        0x03, 0x6F, 0x00, // externref immutable global
      ];
      final bytes = _buildModule(<List<int>>[
        _importSection(<List<int>>[rawImport]),
      ]);
      final result = WasmInspector.inspect(bytes);

      expect(result.valid, isTrue, reason: result.error);
      expect(result.stringBloat.importedStringCount, 1);
      expect(result.stringBloat.importedStringBytes, 4);
    });
  });

  group('WasmInspector bloat detection (Import and Data sections)', () {
    test('detects base64 blobs, embedded TTF/OTF headers, SVG paths, and '
        'grammar/locale clusters across Import and Data', () {
      final ttfBase64 = 'AAEAAA${'Ab+/' * 1022}==';
      final otfDataUri = 'data:font/otf;base64,T1RUT${'B+C/' * 1025}B==';
      final genericBase64 = 'C+D/' * 1050;
      const svgDirect =
          'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2z';
      const svgAttr =
          '<svg><path d="M10 10 L20 20 C30 30 40 40 50 50 Z"/></svg>';
      const keywordTable =
          'abstract async await break case catch class const continue default '
          'else enum export extends final finally for function if implements '
          'import interface return static switch throw try var void while';
      const grammarScopes =
          '{"scopeName": "source.dart", "patterns": [ '
          '{"name": "keyword.control.dart"}, '
          '{"name": "entity.name.function.dart"}]}';
      const localeTable =
          'af_ZA ar_EG de_DE en_US es_ES fr_FR it_IT ja_JP ko_KR pt_BR zh_CN';

      final imports = <List<int>>[
        _stringConstantImport(ttfBase64),
        _stringConstantImport(svgDirect),
        _stringConstantImport(keywordTable),
      ];

      final dataSegments = <List<int>>[
        // Active segment (flags 0x00) with extended-const offset expression
        _activeDataSegment0(
          <int>[
            0x41, ..._encodeS32(1024), // i32.const 1024
            0x41, ..._encodeS32(16), // i32.const 16
            0x6A, // i32.add
            0x0B, // end
          ],
          <int>[
            0x00,
            ...utf8.encode(otfDataUri),
            0x00,
            0x00,
            ...utf8.encode(svgAttr),
            0x00,
          ],
        ),
        // Passive segment (flags 0x01)
        _passiveDataSegment(<int>[
          ...utf8.encode(genericBase64),
          0x00,
          ...utf8.encode(grammarScopes),
          0x00,
        ]),
        // Active segment with explicit memidx (flags 0x02) + global.get expr
        _activeDataSegment2(1, <int>[
          0x23, ..._encodeU32(0), // global.get 0
          0x0B, // end
        ], utf8.encode(localeTable)),
      ];

      final bytes = _buildModule(<List<int>>[
        _importSection(imports),
        _dataSection(dataSegments),
      ]);
      final result = WasmInspector.inspect(bytes);

      expect(result.valid, isTrue, reason: result.error);
      final bloat = result.stringBloat;
      expect(bloat.importedStringCount, 3);
      expect(
        bloat.importedStringBytes,
        ttfBase64.length + svgDirect.length + keywordTable.length,
      );
      expect(bloat.base64BlobCount, 3);
      expect(
        bloat.base64BlobBytes,
        ttfBase64.length + ('T1RUT'.length + 4100 + 3) + genericBase64.length,
      );
      expect(bloat.embeddedTtfCount, 2);
      expect(bloat.svgPathCount, 2);
      expect(
        bloat.svgPathBytes,
        svgDirect.length + 'M10 10 L20 20 C30 30 40 40 50 50 Z'.length,
      );
      expect(bloat.grammarClusterCount, 3);
      expect(bloat.topSamples, hasLength(5));
      expect(bloat.topSamples.first, startsWith('[base64 4200B]'));
      expect(bloat.topSamples[1], startsWith('[base64/ttf 4108B]'));
      expect(bloat.topSamples[2], startsWith('[base64/ttf 4096B]'));
    });

    test('ignores 9-byte stripped Custom(name) module-name stub and '
        'pure-alphanumeric Unicode RLE tables', () {
      // Exact dart2wasm stripped Custom(name) payload: subsection 0x00 ("M").
      final strippedNameSection = _customSection('name', <int>[
        0x00,
        0x02,
        0x01,
        0x4D,
      ]);
      // Mimics Flutter's 81,551-byte pure-alphanumeric Unicode RLE table.
      final rleTable = ('1eA63W95E95G92R95F95O95Rb25C63H95Tc25Ch63H92Sa' * 1773)
          .substring(0, 81551);
      final bytes = _buildModule(<List<int>>[
        _importSection(<List<int>>[_stringConstantImport(rleTable)]),
        strippedNameSection,
      ]);

      final result = WasmInspector.inspect(bytes);
      expect(result.valid, isTrue);
      expect(result.sectionBytes, containsPair('Custom(name)', 9));
      expect(result.unstrippedNameSectionBytes, 0);
      expect(result.stringBloat.base64BlobCount, 0);
      expect(result.stringBloat.embeddedTtfCount, 0);
      expect(result.stringBloat.topSamples, isEmpty);
    });

    test('caps topSamples at 5 and ignores normal prose, short base64, and '
        'separator lines', () {
      final imports = <List<int>>[
        // Short base64 (< 4096) should not be counted
        _stringConstantImport('AAEAAA${'A' * 1000}'),
        // Non-alnum separator line of 5000 dashes is not base64
        _stringConstantImport('-' * 5000),
        // Normal English prose mentioning a few keywords
        _stringConstantImport(
          'If you want to return a new class for this case, try to switch '
          'the default option while we continue working on the user profile.',
        ),
        // 7 genuine SVG paths -> topSamples must remain capped at 5
        for (var i = 0; i < 7; i++)
          _stringConstantImport(
            'M0 0 L${10 + i} ${20 + i} C30 30 40 40 50 50 Z',
          ),
      ];

      final result = WasmInspector.inspect(
        _buildModule(<List<int>>[_importSection(imports)]),
      );

      expect(result.valid, isTrue);
      expect(result.stringBloat.base64BlobCount, 0);
      expect(result.stringBloat.embeddedTtfCount, 0);
      expect(result.stringBloat.grammarClusterCount, 0);
      expect(result.stringBloat.svgPathCount, 7);
      expect(result.stringBloat.topSamples, hasLength(5));
    });

    test('detects CLDR skeleton and timezone tables as grammar/locale '
        'clusters', () {
      const cldr =
          '{"yMMMMEEEEd": "EEEE, MMMM d, y", "yMMMMd": "MMMM d, y", '
          '"yMMMd": "MMM d, y", "Hms": "HH:mm:ss"}';
      const timezones =
          'America/New_York Europe/London Asia/Tokyo Africa/Cairo '
          'Pacific/Auckland Australia/Sydney';
      final result = WasmInspector.inspect(
        _buildModule(<List<int>>[
          _importSection(<List<int>>[
            _stringConstantImport(cldr),
            _stringConstantImport(timezones),
          ]),
        ]),
      );

      expect(result.valid, isTrue);
      expect(result.stringBloat.grammarClusterCount, 2);
    });
  });

  group('WasmInspector malformed, truncated, and adversarial DoS inputs', () {
    test('rejects empty, short, bad magic, and wrong version binaries', () {
      expect(WasmInspector.inspect(Uint8List(0)).valid, isFalse);
      expect(
        WasmInspector.inspect(Uint8List.fromList(<int>[0, 97])).valid,
        isFalse,
      );
      expect(
        WasmInspector.inspect(
          Uint8List.fromList(<int>[0x7F, 0x45, 0x4C, 0x46, 1, 0, 0, 0]),
        ).valid,
        isFalse,
      );
      expect(
        WasmInspector.inspect(
          Uint8List.fromList(<int>[0x00, 0x61, 0x73, 0x6D, 2, 0, 0, 0]),
        ).valid,
        isFalse,
      );
    });

    test('rejects adversarial 0xFFFFFFFF section length and vector counts '
        'without OOM or hang', () {
      // Section declared length = 0xFFFFFFFF
      final hugeSection = Uint8List.fromList(<int>[
        ..._wasmHeader(),
        10, // Code section
        ..._encodeU32(0xFFFFFFFF),
      ]);
      expect(WasmInspector.inspect(hugeSection).valid, isFalse);

      // Import vector count = 0xFFFFFFFF
      final hugeImportCount = _buildModule(<List<int>>[
        _section(2, _encodeU32(0xFFFFFFFF)),
      ]);
      expect(WasmInspector.inspect(hugeImportCount).valid, isFalse);

      // Data vector count = 0xFFFFFFFF
      final hugeDataCount = _buildModule(<List<int>>[
        _section(11, _encodeU32(0xFFFFFFFF)),
      ]);
      expect(WasmInspector.inspect(hugeDataCount).valid, isFalse);

      // Custom section name length = 0xFFFFFFFF
      final hugeCustomName = _buildModule(<List<int>>[
        _section(0, _encodeU32(0xFFFFFFFF)),
      ]);
      expect(WasmInspector.inspect(hugeCustomName).valid, isFalse);
    });

    test('rejects overlong/invalid LEB128 and truncated sections', () {
      // Overlong u32 (5th byte has bit 4 set: 0x10)
      final badU32 = Uint8List.fromList(<int>[
        ..._wasmHeader(),
        1,
        0x80,
        0x80,
        0x80,
        0x80,
        0x10,
      ]);
      expect(WasmInspector.inspect(badU32).valid, isFalse);

      // Truncated LEB128 at EOF
      final truncatedLeb = Uint8List.fromList(<int>[..._wasmHeader(), 1, 0x80]);
      expect(WasmInspector.inspect(truncatedLeb).valid, isFalse);

      // Invalid s33 heaptype in WasmGC global import (bad sign bits 0x20)
      final badS33 = _buildModule(<List<int>>[
        _importSection(<List<int>>[
          _importEntry('env', 'bad', <int>[
            0x03,
            0x64,
            0x80,
            0x80,
            0x80,
            0x80,
            0x20,
            0x00,
          ]),
        ]),
      ]);
      expect(WasmInspector.inspect(badS33).valid, isFalse);

      // Invalid u64 in memory64 limits (10th byte > 0x01)
      final badU64 = _buildModule(<List<int>>[
        _importSection(<List<int>>[
          _importEntry('env', 'm64', <int>[
            0x02,
            0x04,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x02,
          ]),
        ]),
      ]);
      expect(WasmInspector.inspect(badU64).valid, isFalse);
    });

    test('rejects unknown section IDs, bad import descriptors, trailing bytes, '
        'and malformed data segments', () {
      // Unknown section ID 14
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _section(14, <int>[0x00]),
          ]),
        ).valid,
        isFalse,
      );

      // Unknown import kind 0x05
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _importSection(<List<int>>[
              _importEntry('env', 'x', <int>[0x05]),
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Invalid global mutability 0x02
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _importSection(<List<int>>[
              _importEntry('env', 'g', <int>[0x03, 0x7F, 0x02]),
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Invalid tag attribute 0x01
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _importSection(<List<int>>[
              _importEntry('env', 't', <int>[0x04, 0x01, 0x00]),
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Invalid limits flags 0x08
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _importSection(<List<int>>[
              _importEntry('env', 'm', <int>[0x02, 0x08, 0x01]),
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Invalid reftype 0x55
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _importSection(<List<int>>[
              _importEntry('env', 't', <int>[0x01, 0x55, 0x00, 0x01]),
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Trailing garbage byte in Import section
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _section(2, <int>[0x00, 0xFF]),
          ]),
        ).valid,
        isFalse,
      );

      // Unterminated data offset expression (missing 0x0B)
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _dataSection(<List<int>>[
              <int>[0x00, 0x41, 0x00],
            ]),
          ]),
        ).valid,
        isFalse,
      );

      // Invalid data segment flags 0x03
      expect(
        WasmInspector.inspect(
          _buildModule(<List<int>>[
            _dataSection(<List<int>>[
              <int>[0x03, 0x00],
            ]),
          ]),
        ).valid,
        isFalse,
      );
    });
  });

  group('WasmInspectionResult toJson stability', () {
    test('produces deterministic, JSON-encodable output', () {
      final bytes = _buildModule(<List<int>>[
        _importSection(<List<int>>[
          _importEntry('wasm:js-string', 'length', <int>[0x00, 0x00]),
          _importEntry('WebAssembly', 'JSTag', <int>[0x04, 0x00, 0x01]),
          _stringConstantImport('M0 0 L10 10 L20 0 Z'),
        ]),
        _customSection('name', <int>[0x01, 0x00]),
        _customSection('sourceMappingURL', _encodeName('main.wasm.map')),
      ]);

      final first = jsonEncode(WasmInspector.inspect(bytes).toJson());
      final second = jsonEncode(WasmInspector.inspect(bytes).toJson());
      expect(first, second);

      final decoded = jsonDecode(first) as Map<String, Object?>;
      expect(decoded, containsPair('valid', isTrue));
      expect(decoded, containsPair('total_bytes', bytes.length));
      expect(decoded, isNot(contains('error')));
      expect(decoded, containsPair('uses_js_string_builtins', isTrue));
      expect(decoded, containsPair('uses_js_tag_exception_handling', isTrue));
      expect(decoded, containsPair('unstripped_name_section_bytes', 7));
      expect(decoded, containsPair('source_mapping_url', 'main.wasm.map'));
      final bloat = decoded['string_bloat']! as Map<String, Object?>;
      expect(bloat, containsPair('imported_string_count', 1));
      expect(bloat, containsPair('svg_path_count', 1));
      expect(
        bloat,
        containsPair('top_samples', <String>['[svg 19B] M0 0 L10 10 L20 0 Z']),
      );
    });

    test('includes error key on invalid result JSON', () {
      final decoded = jsonDecode(
        jsonEncode(WasmInspector.inspect(Uint8List(2)).toJson()),
      ) as Map<String, Object?>;
      expect(decoded, containsPair('valid', isFalse));
      expect(decoded, containsPair('total_bytes', 2));
      expect(decoded, containsPair('error', isA<String>()));
      expect(decoded, isNot(contains('source_mapping_url')));
    });
  });

  group('Flutter Web platform lookup table classification', () {
    test('separates base36 CSV and RLE Unicode tables from app strings', () {
      final base36Csv = List<String>.generate(
        5000,
        (int i) => '${i.toRadixString(36)},',
      ).join();
      final rleTable = '1eA63W95E95G92R95F95O95Rb25C63H95Tc' * 600;
      const appString = 'Hello Flutter app string';

      final bytes = _buildModule(<List<int>>[
        _importSection(<List<int>>[
          _stringConstantImport(base36Csv),
          _stringConstantImport(rleTable),
          _stringConstantImport(appString),
        ]),
      ]);

      final result = WasmInspector.inspect(bytes);
      expect(result.valid, isTrue);
      final bloat = result.stringBloat;
      expect(bloat.platformTableCount, 2);
      expect(bloat.platformTableBytes, base36Csv.length + rleTable.length);
      expect(bloat.appImportedStringBytes, appString.length);
      expect(bloat.base64BlobCount, 0);
      expect(bloat.grammarClusterCount, 0);
    });

    test('does not classify real base64 or JSON payloads as engine tables', () {
      final base64Blob =
          'AAEAAAALAIAAAwAwR1NVQrD+s+0AAAE4AAAAQk9TLzJAKEx+AAABfAAAAFZjbWFw' *
          350;
      final jsonBlob = '{"key":"value with spaces","n":123},' * 600;

      final bytes = _buildModule(<List<int>>[
        _importSection(<List<int>>[
          _stringConstantImport(base64Blob),
          _stringConstantImport(jsonBlob),
        ]),
      ]);

      final bloat = WasmInspector.inspect(bytes).stringBloat;
      expect(bloat.platformTableCount, 0);
      expect(bloat.platformTableBytes, 0);
      expect(bloat.appImportedStringBytes, base64Blob.length + jsonBlob.length);
      expect(bloat.base64BlobCount, 1);
      expect(bloat.embeddedTtfCount, 1);
    });
  });
}

Uint8List _wasmHeader() =>
    Uint8List.fromList(<int>[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

Uint8List _buildModule(List<List<int>> sections) {
  final builder = BytesBuilder()..add(_wasmHeader());
  for (final section in sections) {
    builder.add(section);
  }
  return builder.toBytes();
}

List<int> _section(int id, List<int> payload) => <int>[
  id,
  ..._encodeU32(payload.length),
  ...payload,
];

List<int> _customSection(String name, List<int> body) =>
    _section(0, <int>[..._encodeName(name), ...body]);

List<int> _importSection(List<List<int>> entries) {
  final payload = <int>[..._encodeU32(entries.length)];
  for (final entry in entries) {
    payload.addAll(entry);
  }
  return _section(2, payload);
}

List<int> _importEntry(String module, String field, List<int> desc) => <int>[
  ..._encodeName(module),
  ..._encodeName(field),
  ...desc,
];

List<int> _stringConstantImport(String value) =>
    _importEntry('', value, <int>[0x03, 0x64, ..._encodeS33(-17), 0x00]);

List<int> _dataSection(List<List<int>> segments) {
  final payload = <int>[..._encodeU32(segments.length)];
  for (final segment in segments) {
    payload.addAll(segment);
  }
  return _section(11, payload);
}

List<int> _activeDataSegment0(List<int> expr, List<int> bytes) => <int>[
  0x00,
  ...expr,
  ..._encodeU32(bytes.length),
  ...bytes,
];

List<int> _passiveDataSegment(List<int> bytes) => <int>[
  0x01,
  ..._encodeU32(bytes.length),
  ...bytes,
];

List<int> _activeDataSegment2(int memIdx, List<int> expr, List<int> bytes) =>
    <int>[
      0x02,
      ..._encodeU32(memIdx),
      ...expr,
      ..._encodeU32(bytes.length),
      ...bytes,
    ];

List<int> _encodeName(String text) {
  final encoded = utf8.encode(text);
  return <int>[..._encodeU32(encoded.length), ...encoded];
}

List<int> _encodeU32(int value) {
  final out = <int>[];
  var remaining = value;
  do {
    var byte = remaining & 0x7F;
    remaining >>>= 7;
    if (remaining != 0) byte |= 0x80;
    out.add(byte);
  } while (remaining != 0);
  return out;
}

List<int> _encodeU64(int value) => _encodeU32(value);

List<int> _encodeS32(int value) => _encodeSigned(value);

List<int> _encodeS33(int value) => _encodeSigned(value);

List<int> _encodeSigned(int value) {
  final out = <int>[];
  var remaining = value;
  while (true) {
    final byte = remaining & 0x7F;
    remaining >>= 7;
    final done =
        (remaining == 0 && (byte & 0x40) == 0) ||
        (remaining == -1 && (byte & 0x40) != 0);
    out.add(done ? byte : byte | 0x80);
    if (done) return out;
  }
}
