<p align="center"><img src="docs/logo.svg" alt="Object file and section records" width="128"></p>

# object-rattle

Read sections and ordinary symbols across ELF, thin Mach-O, COFF and PE.
Write a relocatable COFF file containing one initialized data section.
The compatibility reference is Rust [object 0.41.1](https://docs.rs/object/0.41.1/object/).

**Research preview.** The Rattle record decoders and writer have machine-checked
contracts. A tested Rust adapter walks the tables and resolves names. Relocations,
archives, dynamic symbol lookup and general-purpose writing are missing.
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
`//obj_write`. All file properties borrow from the supplied bytes or
come from record fields. Section names are compared as exact bytes.

```rust
let bytes = obj_write::coff(true, b"sample").unwrap();
let file = object::File::parse(&bytes).unwrap();
let section = file.section_by_name(b".data").unwrap();
assert_eq!(section.file_range, Some((60, 6)));
assert_eq!(section.data, b"sample");
assert!(file.symbols().is_empty());
```

Use `File::sections()` and `File::symbols()` for ordered, borrowed metadata.
A memory-only section can have a nonzero memory size and no file range.
The machine number uses the file format's native encoding. A PE address
includes the image base. The parser checks supported tables eagerly and
returns `None` on failure. Signature detection alone does not validate a file.

```mermaid
flowchart LR
    B[Input bytes] --> K[Format detection]
    B --> W[Checked byte windows]
    W --> D[Header and record decoders]
    K --> F[File adapter]
    D --> F
    F --> S[Sections and symbols]
    P[Data bytes] --> C[COFF writer]
    C --> B
```

## Formal verification

The six `#![total]` libraries pair Rattle source with AnTT models in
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
| `obj_write` | Exact bytes and output length for a single .data COFF object for i386 or x86-64, with rejection beyond the length limit |

The checker rejected [six deliberate value changes](evidence/README.md),
one in each library, with unsolved contract goals.

## What is tested

The adapter in `object/src/lib.rs` traverses commands and tables, joins
names with string tables, resolves file data, handles PE image bases and
interprets ordinary symbols. The tests use the pinned Rust crate to write
objects and read both those objects and synthetic PE images. They compare
170 files, 832 sections and 624 symbols. The corpus spans both ELF and
Mach-O byte orders and word sizes, three COFF machines, PE32 and PE32+.
The upstream reader also checks 18 outputs of the Rattle writer.

A separate boundary corpus compares upstream parse outcomes on 50 ELF
and PE headers. It checks 13 COFF symbol addresses including the last
ordinary section number, 0xfeff, and reserved values from 0xff00 onward.
The harness compares signature detection on all 65,536 two-byte prefixes
padded with zeros to 16 bytes and on every prefix of each fixture. It
exercises near-overflow offsets, truncated inputs and modified table fields.
The harness reported 549,043 cases including local boundary checks.
Readback by the Rust crate is a separate step after that count.
No object file is executed or linked. See [tests/run.sh](tests/run.sh).

## What is missing

- There is no proof of the Rust traversal, cross-record relationships, upstream
  equivalence, writer readback or behavior on arbitrary malformed files.
- No relocation interpretation, segments API, imports, exports, dynamic symbol
  enumeration, compression, debug info, archive support, universal Mach-O,
  XCOFF, Wasm, COFF bigobj or ELF extended numbering.
- Files must fit in 32 bits. Limits are 65,535 sections, commands and symbol
  records each, with at most 4,096 bytes per string-table name. Only ordinary
  decimal long COFF section names are resolved. Some valid files fall outside
  these limits. Unsupported or malformed fields may also pass unexamined.
- The adapter omits symbol section identities, raw common symbol values and
  Mach-O segment names. It rejects inconsistent COFF long-name prefixes,
  even if the upstream reader could resolve the last four bytes.
- The writer has one fixed section name and no symbols or relocations.
  There is no ELF or Mach-O writer and no claim of linker compatibility.

## Project

[Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) ·
[Dependencies](THIRD_PARTY.md) · [Skill](skills/object-rattle/SKILL.md) ·
[GPL-3.0-only](LICENSE)
