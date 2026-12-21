# Validator dependencies

The workspace patches these packages locally so builds use the same code on
all platforms without an additional Git remote.

- [curve25519-dalek 4.1.3](https://github.com/dalek-cryptography/curve25519-dalek)
  and its derive crate include a runtime-dispatched IFMA path for x86 batch
  verification. The Rust sources match the optimized revision. Benchmarks
  and documentation assets outside the build are omitted. See the [library
  license](curve25519-dalek/LICENSE) and [derive licenses](curve25519-dalek-derive/LICENSE-MIT)
  ([Apache option](curve25519-dalek-derive/LICENSE-APACHE)).
- [solana-sha256-hasher 3.1.0](https://github.com/anza-xyz/solana-sdk)
  adds a fixed-size SHA-256 path with runtime feature checks and a portable
  fallback. See the [Apache license](../LICENSE).
