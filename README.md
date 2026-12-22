<p align="center"><img src="docs/logo.svg" alt="Object file and section records" width="128"></p>

# object-rattle

Read sections and ordinary symbols across ELF, thin Mach-O, COFF and PE.
Inspect section relocations in ELF, Mach-O and COFF. Build x86 ELF and
COFF relocatable data objects with named sections, symbols and references.
The compatibility reference is Rust [object 0.41.1](https://docs.rs/object/0.41.1/object/).

**Research preview.** Rattle checks the contracts of the record readers,
record emitters and a small single-section writer. Rust adapters handle
file traversal, name and index resolution, relocation interpretation and
multi-section layout. Those adapters have differential tests only.
This unaudited subset is unsuitable for production use.

## Quickstart

Use x86-64 Linux with Bazel 9.4.0 and Rust with Cargo. Check out
[Rattle at 3237c1496](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
in a sibling directory named `rattle`. MODULE.bazel expects its module at
`../rattle/rattle`. Run from this repository's root. Cargo downloads the
locked reference dependencies on the first run.

```bash
bazel build //...
./tests/run.sh
```

## Read or write

A Rust consumer in the Rattle workspace can depend on `//object` and
`//object_write`. This example describes a pointer to an external data
symbol. It never resolves the symbol or executes any bytes.

```rust
use object_write::{Format, Object};
let mut builder = Object::new(Format::Elf64);
let data = builder.add_data(b".records", &[0; 8], 8).unwrap();
let target = builder.declare(b"external_data").unwrap();
builder.reference(data, 0, target).unwrap();
let bytes = builder.write().unwrap();

let file = object::File::parse(&bytes).unwrap();
let records = file.section_by_name(b".records").unwrap();
assert_eq!(records.data, &[0; 8]);
let refs = file.relocations(1).unwrap();
assert_eq!(refs[0].target, object::RelocationTarget::Symbol(1));
assert!(file.symbol_by_index(1).unwrap().undefined);
```

The builder accepts `Elf32` and `Coff32` for i386 or `Elf64` and `Coff64`
for x86-64. Use `add_bss` for uninitialized storage, `define` for a symbol
within a section and `declare` for an undefined one. Keep each `SectionId`
and `SymbolId` with its original builder. Different builders can return the
same numeric IDs. Each reference needs a zero-filled pointer-sized slot.
Supply references in increasing, disjoint order per section.
For a single initialized COFF section, `//obj_write` also provides the
fully specified `obj_write::coff(wide, data)` operation.

### Reading metadata

- `File::kind()` distinguishes a relocatable object, executable, dynamic image,
  core or unknown kind. The public machine number uses the format's native
  encoding. Metadata queries retain the layout captured at parse time.
- Use `sections()` for file order. Section indices start at one.
  `section_by_name` returns the first exact byte match. For Mach-O, use
  `section_in_segment` to distinguish equal names. A memory-only section
  can have a nonzero size and no file range. PE addresses include the image base.
- Use `symbols()` for ordinary symbols. Pass each symbol's native index
  to `symbol_info` for defining section, raw section number, raw value and
  weak binding. A common ELF symbol's raw value is its alignment.
  Native indices can have gaps for null symbols, auxiliary rows and STAB records.
- `relocations(section_index)` reads records on demand. Inspect the format-specific
  type, explicit or implicit addend, target, optional subtractor and Mach-O
  bit fields. A raw target number may be unresolved. Look it up with
  `symbol_by_index` or `section_by_index`. Check for unsupported format,
  malformed table, missing section and record-limit errors.

```mermaid
flowchart LR
    B[File bytes] --> D[Rattle record readers]
    D --> F[Rust file adapter]
    F --> S[Sections and symbols]
    F --> R[Relocation metadata]
    P[Data and references] --> L[Rust layout planner]
    L --> C[Rattle record emitters]
    C --> B
```

## Formal verification

The nine `#![total]` libraries pair Rattle source with AnTT models in
`specs/Lib.antt` and proof rules in `proofs/Lib.antt`.
A successful `bazel build //...` checks the contracts for the pinned
x86-64 Linux target. See [SOUNDNESS.md](SOUNDNESS.md) for the proof boundary.

| Target | What is proved |
|---|---|
| `obj_bytes` | Exact borrowed windows or rejection, overflow-safe tests, endian reads at widths 1, 2, 4 and 8, and the first NUL position |
| `obj_kind` | Classification by supported signatures, minimum input length and a bounded PE header position |
| `obj_header` | Exact fixed fields for ELF32/64, Mach-O32/64 and COFF, plus ELF program table and PE directory extent checks |
| `obj_section` | Name index, address, logical size, file offset, file size and storage flag. File size cannot exceed logical size |
| `obj_symbol` | ELF and Mach-O symbol fields and flags, Mach-O debugging record exclusion, raw COFF fields and ordinary section number classification |
| `obj_identity` | ELF, Mach-O and COFF symbol section classification, including common, absolute and reserved numbers |
| `obj_reloc` | Exact ordinary ELF REL/RELA, plain Mach-O and COFF relocation fields, with bounds for Mach-O bit fields |
| `obj_emit` | Byte layout and length of x86 ELF and COFF section, symbol and absolute relocation records and the COFF file header |
| `obj_write` | Exact bytes and output length for a single .data COFF object for i386 or x86-64, with rejection beyond the length limit |

[All 27 deliberate changes to record values](evidence/README.md) left
open contract goals. The evidence separates author and independent review cases.

## What is tested

The adapter in `object/src/lib.rs` traverses commands and tables, joins
names with string tables, resolves file data, handles PE image bases and
interprets ordinary symbols. The tests use the pinned Rust crate to write
objects and read both those objects and synthetic PE images. They compare
183 files, 878 sections, 700 symbols and 31 relocations.
The corpus spans both ELF and
Mach-O byte orders and word sizes, three COFF machines, PE32 and PE32+.
The comparison includes 13 pairs of duplicate section names, file and
common symbols, raw relocation types, signed addends and native target indices.
The upstream reader checks 18 outputs of the Rattle writer and 16 more
ELF and COFF outputs from the multi-section builder. Each of the latter
has two initialized sections, BSS, three symbols and two relocations.
Two more COFF cases exercise long section names with no symbols.

A separate boundary corpus compares upstream parse outcomes on 50 ELF
and PE headers. It checks 13 COFF symbol addresses including the last
ordinary section number, 0xfeff, and reserved values from 0xff00 onward.
The harness compares signature detection on all 65,536 two-byte prefixes
padded with zeros to 16 bytes and on every prefix of each fixture. It
exercises near-overflow offsets, truncated inputs and modified table fields.
The harness reported 557,228 cases including local boundary checks.
Readback by the Rust crate is a separate step after that count.
No object file is executed or linked. See [tests/run.sh](tests/run.sh).

## What is missing

- There is no proof of the Rust traversal, cross-record relationships, upstream
  equivalence, writer readback or behavior on arbitrary malformed files.
- No relocation application or linking. The reader exposes raw relocation
  types. PE base relocations, ELF dynamic and compressed relocations,
  MIPS64 little-endian relocation layouts, COFF extended relocation counts
  and scattered Mach-O records are outside the profile.
- No segments API, import or export tables, dynamic symbol
  enumeration, compression, debug info, archive support, universal Mach-O,
  XCOFF, Wasm, COFF bigobj or ELF extended numbering.
- Files must fit in 32 bits. Limits are 65,535 sections, commands and symbol
  records each, with at most 4,096 bytes per string-table name. Only ordinary
  decimal long COFF section names are resolved. Some valid files fall outside
  these limits. Unsupported or malformed fields may also pass unexamined.
- The adapter rejects inconsistent COFF long-name prefixes, even if the
  upstream reader could resolve the last four bytes. Relocation queries
  cap input at 65,535 rows per section.
- The multi-section builder writes little-endian x86 data objects only,
  with global symbols and pointer-sized absolute references. COFF symbols
  omit declared sizes. Limits are 4,096 sections, 65,534 symbols and
  references each, alignment up to 8,192 and 32 MiB of output.
  Name and generated name fields must fit the supported encodings.
  There is no Mach-O writer, lossless file rewriting or claim of linker
  compatibility.

## Project

[Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) ·
[Dependencies](THIRD_PARTY.md) · [Skill](skills/object-rattle/SKILL.md) ·
[GPL-3.0-only](LICENSE)
