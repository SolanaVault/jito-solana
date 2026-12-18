# Linux one-shot socket placement

Based on Servo ipc-channel 0.20.2 from crates.io, SHA-256
`f93600b5616c2d075f8af8dbd23c1d69278c5d24e4913d220cbc60b14c95c180`.
Upstream licenses and source headers are retained. The manifest omits benchmarks
and disables publishing.

The Linux `IpcOneShotServer::new_in` constructor selects the parent of a
mode-0700 temporary directory per listener. The Unix binder checks socket
path length and owns the descriptor during setup. Existing constructors keep
their default directory. Message encoding and descriptor transfer are unchanged.
Keep the validator and the Vault API on one copy of this crate.
