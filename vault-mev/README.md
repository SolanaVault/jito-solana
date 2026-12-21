# Vault validator service

The optional Vault service is linked into `agave-validator`. The validator
builds and runs independently of the client. Omit `--vault-mev-config` to
leave the service disabled. External Geyser plugins use their usual options.

## Inspect the active configuration

On the trusted full RPC endpoint, call `getVaultMevStatus` with no arguments.
A disabled service returns `{"enabled":false}`. An enabled service returns
`enabled`, `protocolVersion`, `priorityFeeWallet`, `settlementProgram` and
`indexConfig`. The two addresses are public keys or null.
`indexConfig` advertises the preferred format for the next configuration.
This build reports `arber_program_index` even when loading explicit rules.
Older builds report `program_accounts`. Changes take effect at startup.
Keep this endpoint local. Check query coverage separately with
`getVaultMevProgramAccountsStatus` before using the index.

## Local IPC setup

Only grant access to a trusted local client. The IPC channel carries
transaction and account data and accepts simulation and submission requests.

1. For a Docker client, create `/run/vault-ipc/validator` and
   `/run/vault-ipc/client` at boot before starting the validator. Give each
   mode `0700` and the validator user's UID and GID.
2. Save this JSON example as a protected file outside the source tree.

   ```json
   {
     "ipc_control_path": "/run/vault-ipc/validator/control",
     "metrics_port": null,
     "get_account_socket": {
       "enabled": true,
       "socket_path": "/run/vault-ipc/validator/accounts.sock"
     }
   }
   ```

3. Add `--vault-mev-config /absolute/path/vault-mev.json` to the validator
   command. Unknown configuration fields are rejected.
   Only enable the account socket for clients that need it.
4. On Linux the control file names a socket in a fresh private subdirectory
   beside that file. Keep the parent path short and writable. The validator
   needs no `TMPDIR` override. The account socket binds at its configured path.
5. Mount the validator directory read-only and the client directory read/write
   at identical absolute paths inside the container. Run the client with the
   validator's effective host UID. Set the **client's** temporary directory to
   the client directory so the validator can reach its reply sockets. Keep the
   host temporary directory, validator identity and ledger outside Docker.

## Prometheus metrics

Metrics are disabled when `metrics_port` is omitted or set to `null`.
Setting a numeric port alone binds to `127.0.0.1`. To listen on all IPv4
interfaces, set both fields at the top level of `vault-mev.json`.

```json
{
  "ipc_control_path": "/run/vault-ipc/validator/control",
  "metrics_port": 9463,
  "metrics_bind_ip": "0.0.0.0"
}
```

`metrics_bind_ip` accepts an IPv4 or IPv6 address without a port. The
endpoint has no authentication, so restrict access to trusted scrapers.

## Compatibility

This release uses stream protocol **11** from the [pinned API](Cargo.toml).
Check both stream acknowledgements and the session ID before submitting.
The result stream supplies one submission channel and two simulation
channels. Correlate replies by session and request ID. Wait for subscription
activation before relying on new filters. Reconnect and open a fresh session
after a restart.

The validator uses the built-in Arber program
`B6k1xRwxA9GitJxEPz7NjHFv4Q9tTPChncj7cFhxLgsE` for WSOL accounting and
direction-based ordering. With Vault MEV enabled, `getVaultMevStatus` reports
this address in `settlementProgram`. No program setting is required.

For failure attribution, the optional `VAULT_MEV_FAILURE_MARKER` sets the
program log prefix. It defaults to `PROFIT_GUARD_FAILURE`. The invocation
stack identifies the emitter.

Test simulation, submission,
standing cancellation and reconnect on a test ledger before deployment.
To disable the service, stop the client and restart the validator without
the configuration option.

## Program account discovery

The index stays off unless you enable `arber_program_index` or supply
explicit `program_accounts` rules. Use a trusted endpoint for `--full-rpc-api`.
Any caller with full RPC access can see program IDs, filter offsets, counts
and index usage and can request covered scans.

### Compact Arber settings

Run `./arber init` in the operator checkout to generate the settings for the
installed image. For Arber v0.3.13 the following block belongs at the top
level of the existing Vault config. Use the **trading payer public key**.
Keep the validator identity and the priority-fee signer separate.

```json
{
  "arber_program_index": {
    "enabled": true,
    "payer": "<TRADING_PAYER_PUBLIC_KEY>",
    "liquidation": { "kamino": true, "marginfi": true }
  }
}
```

The [built-in rules](src/arber_program_index.rs) expand once at startup,
before AccountsDb restores the snapshot. The enabled index covers payer
lookup tables, both token programs, stake pools and Vault Unstaker V3.
`global_alts`, `pumpswap_detours`, `dormant_siblings` and `jupiter_venues`
default to true. Together these provide 27 rules. The `jupiter_venues` switch
includes Deriverse spot and Byreal CLMM. Both rules match the first eight
bytes without a size filter and can use the protected reserve. Deriverse
markets can vary in length.

Each optional group under `liquidation` (`kamino`, `marginfi`, `save`) defaults
to false. The example enables the four Kamino and Marginfi queries
required by v0.3.13, bringing the total to 31. Enabling Save as well
brings it to 32.
These switches control indexing only.

### Explicit and supplementary rules

Existing `program_accounts` lists keep working without changes. Both formats
can coexist. Keep any custom rules in that array. When the same query appears
in both formats it uses a single index and retains protection if either rule
requires it. Conflicting partition offsets fail startup. Back up the config
before migrating. Restore the explicit version before returning to an older
binary that rejects `arber_program_index`.

This synthetic example indexes 64-byte accounts with a two-byte match at
offset 2 and a public key at offset 32. Replace the program and fields
with the intended rules.

```json
{
  "ipc_control_path": "/run/vault-ipc/validator/control",
  "program_accounts": [
    {
      "program": "11111111111111111111111111111111",
      "data_size": 64,
      "memcmp": [[2, [5, 6]]],
      "partition_pubkey_offset": 32,
      "data_slice": [0, 8],
      "protected": false
    }
  ]
}
```

- Each rule requires a base58 program ID. Size, byte comparisons, partition
  and slice are optional. A slice is an offset and length in bytes. Setting
  it restricts the allowed response slice. Partitioned rules for the same
  program must agree on the offset.
- Use at most four filters including size and partition. Each byte comparison
  uses an offset and an array of 1 to 128 bytes. A partitioned scan requires
  a 32-byte comparison at the partition offset.
- Set `protected` to true only for small critical rules. The index reserves
  16 MiB of its 1 GiB growth budget for these rules. The default is false.

Call `getVaultMevProgramAccountsStatus` with an array of expected rules
(omit `protected`). Check `covered` in request order and monitor `index`
for completeness and capacity. Use `getVaultMevProgramAccounts` with the
program ID and a matching program account query. Incomplete coverage or
an exceeded scan limit fails the request. Test the results against
`getProgramAccounts` on the same frozen bank before switching clients.

## Optional priority fee settlement

Supply a dedicated signer with
`--vault-mev-priority-fee-keypair /absolute/path/payment.json`. Give the
client only its public key. The payment account must be a plain system
account with zero data and exactly the rent-exempt minimum. Keep it
separate from the transaction payer and validator identity.

A client opting in must unwrap the full gain to the writable payment
account and leave the first transaction's priority fee at zero. The
leader records the transaction and its payment in order in one entry.
The payment refunds the original transaction fee and pays the remaining
gain after both base fees as a priority fee. Simulations run only the
first transaction. The result reports the payment signature and fee.

The two signatures are independent on other forks. If the payment balance
changes unexpectedly, pause settlement, allow outstanding blockhashes to
expire and reconcile the balance before resuming.
