# Vault validator service

The optional Vault service is linked into `agave-validator`. The validator
builds and runs independently of the client. Omit `--vault-mev-config` to
leave the service disabled. External Geyser plugins use their usual options.

## Local IPC setup

Only grant access to a trusted local client. The IPC channel carries
transaction and account data and accepts simulation and submission requests.

1. For a Docker client, create `/run/arber-ipc/validator` and
   `/run/arber-ipc/bot` at boot before starting the validator. Give each
   mode `0700` and the validator user's UID and GID.
2. Save this JSON example as a protected file outside the source tree.

   ```json
   {
     "ipc_control_path": "/run/arber-ipc/validator/control",
     "metrics_port": null,
     "get_account_socket": {
       "enabled": true,
       "socket_path": "/run/arber-ipc/validator/accounts.sock"
     }
   }
   ```

3. Add `--vault-mev-config /absolute/path/vault-mev.json` to the validator
   command. Unknown configuration fields are rejected.
   Only enable the account socket for clients that need it.
4. On Linux the control file names a socket in a fresh private subdirectory
   beside that file. Keep the parent path short and writable. The validator
   needs no `TMPDIR` override. The account socket binds at its configured path.
5. Mount the validator directory read-only and the bot directory read/write
   at identical absolute paths inside the container. Run the client with the
   validator's effective host UID. Set the **client's** temporary directory to
   the bot directory so the validator can reach its reply sockets. Keep the
   host temporary directory, validator identity and ledger outside Docker.

## Prometheus metrics

Metrics are disabled when `metrics_port` is omitted or set to `null`.
Setting a numeric port alone binds to `127.0.0.1`. To listen on all IPv4
interfaces, set both fields at the top level of `vault-mev.json`.

```json
{
  "ipc_control_path": "/run/arber-ipc/validator/control",
  "metrics_port": 9463,
  "metrics_bind_ip": "0.0.0.0"
}
```

`metrics_bind_ip` accepts an IPv4 or IPv6 address without a port. The
endpoint has no authentication, so restrict access to trusted scrapers.

## Compatibility

This release uses stream protocol **10** from the [pinned API](Cargo.toml).
Check both stream acknowledgements and the session ID before submitting.
The result stream supplies one submission channel and two simulation
channels. Correlate replies by session and request ID. Wait for subscription
activation before relying on new filters. Reconnect and open a fresh session
after a restart.

The following process settings are optional. Supply them to the validator
before startup if the client requires them.

| Setting | Effect |
| --- | --- |
| `VAULT_MEV_PROGRAM_ID` | Public key of the client settlement program. Without it, WSOL result accounting and direction-based ordering are inactive. Ordinary submission and standing execution remain available. |
| `VAULT_MEV_FAILURE_MARKER` | Program log prefix retained for failure attribution. Defaults to `PROFIT_GUARD_FAILURE`. The invocation stack identifies the emitter. |

Use the same program and marker as the client. Test simulation, submission,
standing cancellation and reconnect on a test ledger before deployment.
To disable the service, stop the client and restart the validator without
the configuration option.
