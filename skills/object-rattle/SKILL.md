---
name: object-rattle
description: Work on the object file readers, raw records, ELF and COFF writers and Rust comparisons in object-rattle.
license: GPL-3.0-only
---

# Object files in Rattle

Read README.md, SOUNDNESS.md and SECURITY.md. Use the pinned x86-64 Linux setup.
Run `bazel build //...` for the proof verdict followed by `./tests/run.sh` for interoperability.

Use obj_kind::parse for classification. To inspect ordinary symbols, file ranges,
names and contents, use object::File::parse and its sections() and symbols() methods.
Check the format tag before interpreting the machine field. A memory-only section has no
file range. Resolve offsets through obj_bytes::window and fields through obj_bytes::read.
Pass individual record slices to obj_header, obj_section and obj_symbol. For a single
initialized data section, use obj_write::coff with false for i386 or true for x86-64.

Use section_info(index) and symbol_info(symbol.index) for native identity.
Indices may skip rows. Use relocations(section_index) to inspect ordinary
ELF, COFF and Mach-O metadata. Preserve unsupported and malformed errors.
For multiple data sections, use object_write::Object with a single builder's
SectionId and SymbolId values. Check the pointer width, zero-filled relocation
slot and increasing offsets. Preserve readback coverage through the pinned
Rust library. Proved record bytes do not imply a proof of file layout.

Keep inputs inert. Never run or load fixtures. For changes to a field or offset,
check the upstream definitions in object 0.41.1, update the exact AnTT model,
and add an independent fixture to the oracle and a boundary regression.
Distinguish the proved record operations from the tested adapter and fixture harness.
