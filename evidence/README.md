# Deliberate implementation changes

Each line of [planted-bugs.tsv](planted-bugs.tsv) gives the name, original
text, replacement and source path, separated by tabs. Apply each replacement
once to the implementation in isolation, leave all contracts and AnTT models
intact and run `bazel build //PACKAGE` for that source directory. Restore the
original file before moving to the next row.

On x86-64 Linux with Rattle 3237c1496, all six author substitutions gave exit
1 with unsolved postconditions. The clean source built with exit 0 afterward.
These are checks of the existing contracts, separate from an independent review.

| Change | Open goal |
|---|---|
| Read the little-endian word in halfword-reversed order | `specs.word` |
| Use the larger PE length instead of the smaller one | `specs.coff` in obj_section and the stored-length bound |
| Use ELF class 3 to select 64-bit files | `specs.classify` |
| Read ELF64 section offset from the program header offset field | `specs.elf` in obj_header |
| Classify global ELF info byte 16 as local | `specs.elf` in obj_symbol |
| Claim data starts at offset 64 instead of 60 | `specs.header` |

## Independent review

A separate review supplied the eight cases in [independent.tsv](independent.tsv).
Each was applied alone to the implementation in ecca7ea. All eight builds
exited 1 with unsolved postconditions. The restored build exited 0.

| Change | Open contract |
|---|---|
| Reverse big-endian halfword order | obj_bytes half |
| Inspect PE magic two bytes too early | obj_kind pe |
| Swap Mach-O command count and byte length | obj_header macho |
| Treat ELF type 7 as memory only instead of type 8 | obj_section elf |
| Mistake Mach-O type 17 for zero fill | obj_section present |
| Clear ELF absolute values instead of common values | obj_symbol elf |
| Drop Mach-O common size | obj_symbol macho |
| Remove the initialized-data flag from a COFF section | obj_write header |

These mutations predate the new identity, relocation and record emitter
libraries. They exercise the original record operations and writer.

## Additional record libraries

The new identity, relocation and emitter libraries have five
[author substitutions](expanded.tsv) and eight separate
[review substitutions](audit.tsv). Each build exited 1 with an open
contract goal listed below. Each restored set of record libraries
built with exit status 0.

| Author substitution | Open contract |
|---|---|
| Interpret the wrong value as an undefined COFF symbol | obj_identity coff |
| Divide the ELF64 symbol field by twice its scale | obj_reloc elf |
| Invert the external bit for little-endian Mach-O | obj_reloc macho |
| Write the wrong i386 absolute relocation type in ELF | obj_emit elf_reloc |
| Write the wrong i386 absolute relocation type in COFF | obj_emit coff_reloc |

| Independent substitution | Open contract |
|---|---|
| Treat ELF section symbols as file symbols | obj_identity elf |
| Accept Mach-O section number zero as indexed | obj_identity macho |
| Treat weak externals as COFF section symbols | obj_identity coff |
| Read the ELF64 addend from the info field | obj_reloc elf |
| Read the neighboring big-endian Mach-O PC bit | obj_reloc macho |
| Use the COFF offset as the symbol number | obj_reloc coff |
| Exchange the x86 machine tags | obj_emit coff_file |
| Write the data pointer into the relocation field | obj_emit coff_section |

The four sets contain 27 distinct substitutions, including 16 from
independent reviews. They test specific contracts on the affected source
revisions. They do not audit the Rust adapters or the compiler.
