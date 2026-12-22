# Contributing

Use the compiler revision and Linux setup in README.md. Run both commands
from the quickstart. Include the build status and comparison totals in your
change. Keep compiler caches, generated fixtures and personal paths out of Git.

For each format change, describe how to distinguish file bytes from memory
sizes. Add an independent example to the Rust oracle, test truncation and
byte order, then check the relevant AnTT model against the intended layout.
Preserve the existing contracts and totality checks. Do not silence proof
failures or narrow valid inputs to avoid them. Keep the Rust adapter's
limitations explicit. Use only inert synthetic files and follow SECURITY.md.

Contributions are licensed GPL-3.0-only.
