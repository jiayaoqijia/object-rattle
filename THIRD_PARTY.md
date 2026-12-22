# Third-party software

The compatibility reference is [object 0.41.1](https://crates.io/crates/object/0.41.1)
from the [object project](https://github.com/gimli-rs/object), licensed
Apache-2.0 OR MIT. Its crate archive SHA-256 is
`61d294bc254b94d6535104c15fed6c315463ff2fd097f2c8ee4786c70431001b`.
Cargo fetches the reference and dependencies listed in tests/oracle/Cargo.lock
for comparison. No upstream source, sample objects or compiled binaries are
vendored. The tests generate their own inert data.

The build requires a separate [Rattle](https://github.com/anthropics/rattle)
checkout at the revision in README.md. Its compiler, proof checker, library
and Bazel rules retain their own licenses. The source in this repository
is GPL-3.0-only.
