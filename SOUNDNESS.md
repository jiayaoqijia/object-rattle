# Proof boundary

The verdict is an exit status of zero from `bazel build //...` with the
compiler pinned in README.md. The target is x86-64 Linux. The trusted
base includes the compiler translation, checker and imported proof rules,
standard library contracts, backend, runtime and host. Integer bounds and
casts rely on that target's 64-bit usize. Allocation success, time, space,
host failures and the correctness of the build environment are outside
the result.

The models represent bytes by lists of natural numbers. A successful
window returns `take n (drop i xs)` exactly and has length n. Rejection
means the mathematical end exceeds the input length. The executable test
subtracts only after checking the start. Arbitrary offsets can be passed
to read and window. The fixed-width half, word and long helpers require
2, 4 or 8 bytes at the selected offset. Their Rattle callers establish
these preconditions. The Rust traversal uses the checked interfaces.

File classification models signatures at offset zero. The PE check requires
the DOS header and a complete fixed PE32 NT prefix even when inspecting PE32+.
The record models take an individual record with a caller-selected class and
byte order. Their exact results describe the offsets and arithmetic in the
supported layout. The contracts do not establish that the record belongs
to a valid file or that its data fits elsewhere. The Rust adapter applies
separate checked windows for file ranges.

The program table predicate accepts an ordinary ELF table only when
the class-specific stride is correct and the mathematical extent fits the
input. As in object, zero offset or zero count means absence. The extended
count marker 65535 is unsupported at nonzero offsets. The PE predicate
checks the fixed optional header and eight bytes per declared directory.
The caller supplies a slice limited to the optional header. The predicates
check storage bounds without interpreting program headers or directories.

The section model distinguishes logical size from stored size. It excludes
ELF SHT_NOBITS, the three Mach-O zero-fill types and uninitialized COFF.
PE storage is capped at the smaller of raw and virtual size. The symbol
model accounts for ELF common symbols and uses the Mach-O undefined value
as the size of a common symbol. Ordinary COFF section numbers are exactly
1 through 0xfeff. Reserved numbers and zero do not index sections. The
symbol address calculation, COFF auxiliary records and storage classes
are interpreted in the Rust adapter.

The identity library classifies the symbol's association with a section
using the raw file type fields. Indexed results carry a positive number.
The adapter retains those numbers and raw symbol values independently
of normalized addresses. Its private layout stores the original format,
endianness and machine to keep queries independent of public summary edits.

The relocation library checks record widths, plain field extraction and
ELF addend bits in the ordinary layouts. A caller must distinguish plain
Mach-O records from scattered or paired entries. The adapter finds tables,
interprets signed addends, combines selected pairs and adjusts relative
addends. Those steps have tests only. A raw index can lack a corresponding
record. No relocation is applied, and no link result is guaranteed.

The obj_write contract fixes a 60-byte header, a 32-bit payload length field,
file offset 60 and an unchanged payload. The result fits in a 32-bit file
length or the call returns None. The AnTT specification describes bytes
independently of the file reader. Interoperability with the upstream
reader is tested separately.

For multi-section files, obj_emit fixes the byte sequences and lengths
of the individual COFF header and ELF and COFF section, symbol and absolute
relocation records. The separate object_write adapter chooses section
indices, offsets, padding, names, string tables, ELF file headers and
record order. It assembles the file and enforces profile limits. This
composition is tested only. The upstream reader checks both symbol and
relocation target identity in the emitted files.

All claims about the adapter, generated corpus, comparison harness, symbol
names, command iteration, full file parsing and writer interoperability
are empirical. Rust compilation does not add functional contracts to those
components. A matching implementation and model can share a layout error.
The comparison suite samples behavior and does not prove equivalence.
