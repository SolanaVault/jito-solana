<p align="center">
  <a href="https://anza.xyz">
    <img alt="Anza" src="https://i.postimg.cc/VkKTnMM9/agave-logo-talc-1.png" width="250" />
  </a>
</p>

[![Build status](https://badge.buildkite.com/3a7c88c0f777e1a0fddacc190823565271ae4c251ef78d83a8.svg)](https://buildkite.com/jito/jito-solana)

# SolanaVault validator

This branch builds on [Jito v4.5.1](https://github.com/jito-foundation/jito-solana/releases/tag/v4.5.1-jito).
It includes the optional [Vault IPC service](vault-mev/README.md).

You can apply `Other performance improvements and backports` directly to
`Vault MEV extensions` or after `Scheduler improvements`. This commit improves
[reward vote delivery](votor-transport/README.md) and shred forwarding.
The `--shred-retransmit-receiver-address-fast` option sends unverified data
shreds. Receivers must verify them before use.

```sh
git submodule update --init --recursive
cargo build --locked --release -p agave-validator --bin agave-validator --features agave-unstable-api
```

The optional `Scheduler improvements` commit adds two local packing modes.
Use `--block-production-method central-scheduler-packing` for fee-aware
packing or `central-scheduler-packing-indexed` for indexed lock wakeups.
Both modes coordinate reservations with bundles and BAM. The default method
is unchanged.

# About

This repository contains Jito's fork of the Solana validator.

We recommend checking out our [Gitbook](https://jito-foundation.gitbook.io/mev/jito-solana/building-the-software) for
more detailed instructions on building and running Jito-Solana.

---

## **1. Install rustc, cargo and rustfmt.**

```bash
$ curl https://sh.rustup.rs -sSf | sh
$ source $HOME/.cargo/env
$ rustup component add rustfmt
```

The `rust-toolchain.toml` file pins a specific rust version and ensures that
cargo commands run with that version. Note that cargo will automatically install
the correct version if it is not already installed.

On Linux systems you may need to install libssl-dev, pkg-config, zlib1g-dev, protobuf etc.

On Ubuntu:
```bash
$ sudo apt-get update
$ sudo apt-get install libssl-dev libudev-dev pkg-config zlib1g-dev llvm clang cmake make libprotobuf-dev protobuf-compiler libclang-dev
```

On Fedora:
```bash
$ sudo dnf install openssl-devel systemd-devel pkg-config zlib-devel llvm clang cmake make protobuf-devel protobuf-compiler perl-core clang-devel
```

## **2. Download the source code.**

```bash
$ git clone https://github.com/jito-foundation/jito-solana.git
$ cd jito-solana
```

## **3. Build.**

```bash
$ ./cargo build
```

> [!NOTE]
> Note that this builds a debug version that is **not suitable for running a testnet or mainnet validator**. Please read [the install guide](https://docs.anza.xyz/cli/install#build-from-source) for instructions to build a release version for test and production uses.

## **4. Grant capabilities for XDP (Linux-only).**

XDP transmit is enabled on Linux by default and requires extra capabilities. After building, grant them to the validator binary:

```bash
$ sudo setcap 'cap_net_admin,cap_net_raw+eip' <path-to-agave-validator-binary>
```

For XDP zero-copy mode (`--xdp-zero-copy`), additional capabilities are needed:

```bash
$ sudo setcap 'cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon+eip' <path-to-agave-validator-binary>
```

Use `--xdp-votor-duplicate-public` to also transmit GRE-routed Votor QUIC packets
(including handshakes) through the public default route on the same XDP interface.
This is disabled by default. Both copies retain the same UDP addresses, ports, and
QUIC payload; QUIC discards duplicate packets before application delivery. Traffic
already routed publicly is sent once, and other XDP modules are unaffected.
The extra copy is best-effort and is skipped if the public route, neighbor, MTU,
or ring capacity is unavailable. Logs report cumulative `XDP public duplicates`
requested/sent/skipped counts per TX worker every minute while Votor is sending.
Here `sent` counts frames submitted to the XDP TX ring.
This does not change kernel routes, recover stale peer addresses, or control the
peer's return route.

# Testing

**Run the test suite:**

```bash
$ ./cargo nextest run --profile ci  --cargo-profile ci --config-file .config/nextest.toml
```

### Local testing

From the repository root, start a single-node test validator with a built-in faucet.

```bash
git submodule update --init --recursive
./cargo run --locked -p agave-validator --bin solana-test-validator --features agave-unstable-api -- --ledger local-test-ledger
```

JSON-RPC is available at `http://127.0.0.1:8899`. Press Ctrl+C to stop the validator.

The bundle tests start their own local fixtures. Run them from the repository root.

```bash
./cargo test --locked -p solana-core --features agave-unstable-api,dev-context-only-utils --lib bundle_stage::tests
./cargo test --locked -p solana-rpc-test --features agave-unstable-api --test simulate_bundle
```

### Starting a local testnet

Start your own testnet locally, instructions are in the [online docs](https://docs.anza.xyz/clusters/benchmark).

### Accessing the remote development cluster

* `devnet` - stable public cluster for development accessible via
devnet.solana.com. Runs 24/7. Learn more about the [public clusters](https://docs.anza.xyz/clusters)

# Benchmarking

First, install the nightly build of rustc. `cargo bench` requires the use of the
unstable features only available in the nightly build.

```bash
$ rustup install nightly
```

Run the benchmarks:

```bash
$ cargo +nightly bench
```

# Release Process

The release process for this project is described [here](RELEASE.md).

# Code coverage

To generate code coverage statistics:

```bash
$ scripts/coverage.sh
$ open target/cov/lcov-local/index.html
```

Why coverage? While most see coverage as a code quality metric, we see it primarily as a developer
productivity metric. When a developer makes a change to the codebase, presumably it's a *solution* to
some problem.  Our unit-test suite is how we encode the set of *problems* the codebase solves. Running
the test suite should indicate that your change didn't *infringe* on anyone else's solutions. Adding a
test *protects* your solution from future changes. Say you don't understand why a line of code exists,
try deleting it and running the unit-tests. The nearest test failure should tell you what problem
was solved by that code. If no test fails, go ahead and submit a Pull Request that asks, "what
problem is solved by this code?" On the other hand, if a test does fail and you can think of a
better way to solve the same problem, a Pull Request with your solution would most certainly be
welcome! Likewise, if rewriting a test can better communicate what code it's protecting, please
send us that patch!
