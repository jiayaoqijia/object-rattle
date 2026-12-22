# Security

This is an unaudited research preview. Run it on inert synthetic inputs in
a resource-limited environment. Never execute an object, map it as executable,
resolve external symbols or use a parser result to authorize a load. Treat
names, offsets and strings as untrusted bytes. Escape names before display.

The adapter caps sections, symbol entries and load commands at 65,535 each.
A relocation query decodes up to 65,535 rows. Check raw target and
subtractor indices against the relevant table before using them.
Treat SectionId and SymbolId as builder-local. Numeric handles can collide
across builders. The multi-section writer caps file output at 32 MiB but
can allocate additional working buffers. Never treat an emitted object as
validated for execution.
Names in string tables are limited to 4,096 bytes. It borrows section data
and allocates metadata eagerly. Overlapping byte ranges, repeated string
offsets and large inputs can still consume substantial CPU or memory.
Use independent limits for input bytes, time and process memory. Allocation
failure and compiler defects remain outside the contracts.

Use private vulnerability reporting on the repository if available. If
unavailable, ask the maintainer privately for a reporting channel. Include
the revision, architecture, minimal synthetic bytes and expected behavior.
Do not open a public issue with sensitive material or upload real binaries.
