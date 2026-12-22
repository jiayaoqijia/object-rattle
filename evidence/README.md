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
