use {
    crate::VaultMevService,
    bincode::{self, Options},
    lazy_static::lazy_static,
    log::{error, info, warn},
    prometheus::{Histogram, HistogramOpts, IntCounter, Registry},
    serde::{Deserialize, Serialize},
    solana_core::tx_submit_api::{
        ValidatorTxApi, WORKING_BANK_ACCOUNT_ABORT, WORKING_BANK_ACCOUNT_LOAD_DATA,
        WORKING_BANK_ACCOUNT_SKIP_DATA, WorkingBankAccountStatus, WorkingBankAccountView,
        WorkingBankAccountsStatus,
    },
    std::{
        ffi::c_void,
        fs,
        io::{self, ErrorKind, Read, Write},
        os::unix::{
            fs::{FileTypeExt, PermissionsExt},
            io::AsRawFd,
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
        slice,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    },
};

pub const GET_ACCOUNT_MAGIC: [u8; 4] = *b"VMGA";
pub const GET_ACCOUNTS_METHOD_ID: u16 = 1;

const DEFAULT_SOCKET_PATH: &str = "/tmp/vault-mev-get-accounts.sock";
const DEFAULT_MAX_ACCOUNTS_PER_REQUEST: usize = 512;
const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_INLINE_DATA_LEN: usize = 1024;
const DEFAULT_MAX_CONNECTIONS: usize = 32;
const CLIENT_IO_POLL_INTERVAL: Duration = Duration::from_millis(100);
const RESPONSE_FRAME_OVERHEAD_ESTIMATE: usize = 256;
const RESULT_METADATA_OVERHEAD_ESTIMATE: usize = 128;
const RESULT_MISSING_OVERHEAD_ESTIMATE: usize = 16;
const RESULT_UNCHANGED_OVERHEAD_ESTIMATE: usize = 16;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetAccountSocketConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_socket_path")]
    pub socket_path: String,
    #[serde(default = "default_max_accounts_per_request")]
    pub max_accounts_per_request: usize,
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_max_inline_data_len")]
    pub max_inline_data_len: usize,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

impl Default for GetAccountSocketConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: default_socket_path(),
            max_accounts_per_request: default_max_accounts_per_request(),
            max_request_bytes: default_max_request_bytes(),
            max_response_bytes: default_max_response_bytes(),
            max_inline_data_len: default_max_inline_data_len(),
            max_connections: default_max_connections(),
        }
    }
}

fn default_socket_path() -> String {
    DEFAULT_SOCKET_PATH.to_string()
}

fn default_max_accounts_per_request() -> usize {
    DEFAULT_MAX_ACCOUNTS_PER_REQUEST
}

fn default_max_request_bytes() -> usize {
    DEFAULT_MAX_REQUEST_BYTES
}

fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

fn default_max_inline_data_len() -> usize {
    DEFAULT_MAX_INLINE_DATA_LEN
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

#[derive(Debug)]
pub struct GetAccountSocketServer {
    socket_path: PathBuf,
    exit: Arc<AtomicBool>,
    wakeup_writer: UnixStream,
    handle: Option<JoinHandle<()>>,
    client_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl GetAccountSocketServer {
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.exit.swap(true, Ordering::Relaxed) {
            return;
        }

        let _ = self.wakeup_writer.write_all(&[1]);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        join_client_threads(&self.client_handles);
        remove_socket_file(&self.socket_path);
    }
}

impl Drop for GetAccountSocketServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

pub fn spawn(
    config: GetAccountSocketConfig,
    api: ValidatorTxApi,
    service: Arc<VaultMevService>,
) -> io::Result<GetAccountSocketServer> {
    let socket_path = PathBuf::from(&config.socket_path);
    let listener = bind_listener(&socket_path)?;
    let result = (|| {
        listener.set_nonblocking(true)?;
        let (wakeup_reader, wakeup_writer) = UnixStream::pair()?;
        wakeup_reader.set_nonblocking(true)?;
        let exit = Arc::new(AtomicBool::new(false));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let client_handles = Arc::new(Mutex::new(Vec::new()));
        let accept_exit = Arc::clone(&exit);
        let accept_socket_path = socket_path.clone();
        let accept_client_handles = Arc::clone(&client_handles);
        let handle = thread::Builder::new()
            .name("vault-mev-get-accounts".to_string())
            .spawn(move || {
                accept_loop(
                    listener,
                    accept_socket_path,
                    config,
                    api,
                    wakeup_reader,
                    accept_exit,
                    active_connections,
                    accept_client_handles,
                    service,
                );
            })?;

        Ok(GetAccountSocketServer {
            socket_path: socket_path.clone(),
            exit,
            wakeup_writer,
            handle: Some(handle),
            client_handles,
        })
    })();
    if result.is_err() {
        remove_socket_file(&socket_path);
    }
    result
}

fn bind_listener(socket_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }

    if let Ok(metadata) = fs::symlink_metadata(socket_path) {
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "refusing get account socket symlink {}",
                    socket_path.display()
                ),
            ));
        }
        if !file_type.is_socket() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "get account socket path exists and is not a socket: {}",
                    socket_path.display()
                ),
            ));
        }
        match UnixStream::connect(socket_path) {
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AddrInUse,
                    format!(
                        "get account socket is already active: {}",
                        socket_path.display()
                    ),
                ));
            }
            Err(err) if is_stale_socket_connect_error(err.kind()) => {
                fs::remove_file(socket_path)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "could not verify get account socket is stale at {}: {err}",
                        socket_path.display()
                    ),
                ));
            }
        }
    }

    let listener = UnixListener::bind(socket_path)?;
    // A socket left at umask-default permissions would let any local user read
    // working-bank account data, so a chmod failure must abort the bind.
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    info!(
        "vault-mev get account socket listening on {}",
        socket_path.display()
    );
    Ok(listener)
}

fn is_stale_socket_connect_error(kind: ErrorKind) -> bool {
    kind == ErrorKind::ConnectionRefused
}

fn remove_socket_file(socket_path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(socket_path) else {
        return;
    };
    let file_type = metadata.file_type();
    if !file_type.is_symlink() && file_type.is_socket() {
        let _ = fs::remove_file(socket_path);
    }
}

fn accept_loop(
    listener: UnixListener,
    socket_path: PathBuf,
    config: GetAccountSocketConfig,
    api: ValidatorTxApi,
    wakeup_reader: UnixStream,
    exit: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    client_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    service: Arc<VaultMevService>,
) {
    'outer: while !exit.load(Ordering::Relaxed) && !service.is_shutdown() {
        match wait_for_accept_event(&listener, &wakeup_reader) {
            Ok(AcceptEvent::ListenerReady) => {}
            Ok(AcceptEvent::Wakeup | AcceptEvent::Interrupted) => continue,
            Err(err) => {
                if !exit.load(Ordering::Relaxed) && !service.is_shutdown() {
                    error!(
                        "vault-mev get account socket poll failed on {}: {err}",
                        socket_path.display()
                    );
                }
                break;
            }
        }

        loop {
            if exit.load(Ordering::Relaxed) || service.is_shutdown() {
                break 'outer;
            }

            match listener.accept() {
                Ok((stream, _addr)) => {
                    reap_finished_client_threads(&client_handles);
                    if exit.load(Ordering::Relaxed) || service.is_shutdown() {
                        break;
                    }
                    let previous = active_connections.fetch_add(1, Ordering::Relaxed);
                    if previous >= config.max_connections {
                        active_connections.fetch_sub(1, Ordering::Relaxed);
                        CONNECTION_REJECTED_TOTAL.inc();
                        warn!(
                            "vault-mev get account socket rejected connection: max_connections={}",
                            config.max_connections
                        );
                        continue;
                    }

                    if let Err(err) = stream.set_read_timeout(Some(CLIENT_IO_POLL_INTERVAL)) {
                        warn!("vault-mev get account socket failed to set read timeout: {err}");
                    }
                    if let Err(err) = stream.set_write_timeout(Some(CLIENT_IO_POLL_INTERVAL)) {
                        warn!("vault-mev get account socket failed to set write timeout: {err}");
                    }

                    let client_config = config.clone();
                    let client_active_connections = Arc::clone(&active_connections);
                    let client_exit = Arc::clone(&exit);
                    let client_service = Arc::clone(&service);
                    let spawn_result = thread::Builder::new()
                        .name("vault-mev-get-account-client".to_string())
                        .spawn(move || {
                            let provider = ValidatorGetAccountProvider { api };
                            handle_client(
                                stream,
                                client_config,
                                &provider,
                                client_exit,
                                Some(client_service),
                            );
                            client_active_connections.fetch_sub(1, Ordering::Relaxed);
                        });

                    match spawn_result {
                        Ok(handle) => client_handles.lock().unwrap().push(handle),
                        Err(err) => {
                            active_connections.fetch_sub(1, Ordering::Relaxed);
                            error!(
                                "vault-mev get account socket failed to spawn client thread: {err}"
                            );
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => {
                    if !exit.load(Ordering::Relaxed) {
                        error!(
                            "vault-mev get account socket accept failed on {}: {err}",
                            socket_path.display()
                        );
                    }
                    break;
                }
            }
        }
    }

    join_client_threads(&client_handles);
    remove_socket_file(&socket_path);
    info!("vault-mev get account socket stopped");
}

enum AcceptEvent {
    ListenerReady,
    Wakeup,
    Interrupted,
}

fn wait_for_accept_event(
    listener: &UnixListener,
    wakeup_reader: &UnixStream,
) -> io::Result<AcceptEvent> {
    let mut fds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wakeup_reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
    if result < 0 {
        let err = io::Error::last_os_error();
        return if err.kind() == ErrorKind::Interrupted {
            Ok(AcceptEvent::Interrupted)
        } else {
            Err(err)
        };
    }

    if fds[1].revents != 0 {
        drain_wakeup(wakeup_reader);
        return Ok(AcceptEvent::Wakeup);
    }

    Ok(AcceptEvent::ListenerReady)
}

fn drain_wakeup(wakeup_reader: &UnixStream) {
    let mut wakeup_reader = wakeup_reader;
    let mut buf = [0u8; 64];
    loop {
        match wakeup_reader.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => return,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

fn reap_finished_client_threads(client_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>) {
    let mut finished = Vec::new();
    {
        let mut handles = client_handles.lock().unwrap();
        let mut index = 0;
        while index < handles.len() {
            if handles[index].is_finished() {
                finished.push(handles.swap_remove(index));
            } else {
                index += 1;
            }
        }
    }

    for handle in finished {
        let _ = handle.join();
    }
}

fn join_client_threads(client_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>) {
    let handles = client_handles.lock().unwrap().drain(..).collect::<Vec<_>>();
    for handle in handles {
        let _ = handle.join();
    }
}

fn handle_client<P: GetAccountProvider>(
    mut stream: UnixStream,
    config: GetAccountSocketConfig,
    provider: &P,
    exit: Arc<AtomicBool>,
    service: Option<Arc<VaultMevService>>,
) {
    while !exit.load(Ordering::Relaxed)
        && !service
            .as_ref()
            .is_some_and(|service| service.is_shutdown())
    {
        let payload = match read_frame(&mut stream, config.max_request_bytes, &exit) {
            Ok(Some(payload)) => payload,
            Ok(None) => return,
            Err(ReadFrameError::PayloadTooLarge(len)) => {
                PAYLOAD_TOO_LARGE_TOTAL.inc();
                let _ = write_error_frame(
                    &mut stream,
                    None,
                    GetAccountErrorKind::PayloadTooLarge,
                    format!("request payload {len} exceeds max_request_bytes"),
                );
                return;
            }
            Err(ReadFrameError::Io(err)) => {
                if !matches!(
                    err.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) {
                    warn!("vault-mev get account socket read failed: {err}");
                }
                return;
            }
        };

        REQUESTS_TOTAL.inc();
        let total_start = Instant::now();
        let decoded_request = match decode_request(&payload) {
            Ok(decoded_request) => decoded_request,
            Err(err) => {
                MALFORMED_TOTAL.inc();
                let _ = write_error_frame(
                    &mut stream,
                    err.request_id,
                    GetAccountErrorKind::MalformedFrame,
                    err.message,
                );
                return;
            }
        };
        let request = decoded_request.request;

        match process_request(&request, &config, provider, total_start) {
            Ok(response) => {
                if let Err(err) = write_accounts_frame(
                    &mut stream,
                    response,
                    total_start,
                    &config,
                    decoded_request.protocol,
                ) {
                    warn!("vault-mev get account socket write failed: {err}");
                    return;
                }
            }
            Err(err) => {
                let _ =
                    write_error_frame(&mut stream, Some(request.request_id), err.kind, err.message);
                if err.close_connection {
                    return;
                }
            }
        }
    }
}

enum ReadFrameError {
    Io(io::Error),
    PayloadTooLarge(usize),
}

fn read_frame(
    stream: &mut UnixStream,
    max_request_bytes: usize,
    exit: &AtomicBool,
) -> Result<Option<Vec<u8>>, ReadFrameError> {
    let mut len_bytes = [0u8; 4];
    if !read_exact_interruptible(stream, &mut len_bytes, exit)? {
        return Ok(None);
    }

    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > max_request_bytes {
        return Err(ReadFrameError::PayloadTooLarge(len));
    }

    let mut payload = vec![0u8; len];
    if !read_exact_interruptible(stream, &mut payload, exit)? {
        return Ok(None);
    }
    Ok(Some(payload))
}

fn read_exact_interruptible(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    exit: &AtomicBool,
) -> Result<bool, ReadFrameError> {
    while !buf.is_empty() {
        if exit.load(Ordering::Relaxed) {
            return Ok(false);
        }

        match stream.read(buf) {
            Ok(0) => return Ok(false),
            Ok(read_len) => {
                let tmp = buf;
                buf = &mut tmp[read_len..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::UnexpectedEof
                ) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(ReadFrameError::Io(err)),
        }
    }

    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountRequestFrame {
    pub magic: [u8; 4],
    pub method_id: u16,
    pub request_id: u64,
    pub pubkeys: Vec<[u8; 32]>,
    pub options: GetAccountOptions,
    pub known_freshness_tokens: Option<Vec<Option<GetAccountFreshnessToken>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountOptions {
    pub max_inline_data_len: u32,
    pub inline_token_accounts: bool,
    pub inline_token_2022_accounts: bool,
    pub inline_system_accounts: bool,
    pub metadata_only_executables: bool,
    pub full_data_if_changed: bool,
}

impl Default for GetAccountOptions {
    fn default() -> Self {
        Self {
            max_inline_data_len: DEFAULT_MAX_INLINE_DATA_LEN as u32,
            inline_token_accounts: true,
            inline_token_2022_accounts: true,
            inline_system_accounts: true,
            metadata_only_executables: true,
            full_data_if_changed: false,
        }
    }
}

/// Opaque per-account freshness token.
///
/// Currently this is the account last-write slot, not `working_bank_slot`. It is
/// cheap to expose but does not distinguish multiple writes to the same account
/// within one slot.
pub type GetAccountFreshnessToken = u64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountResponseFrame {
    pub magic: [u8; 4],
    pub request_id: Option<u64>,
    pub response: GetAccountResponseKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GetAccountResponseKind {
    Accounts(GetAccountsResponse),
    Error(GetAccountErrorFrame),
}

#[derive(Debug, Serialize)]
struct GetAccountResponseFrameRef<'a> {
    magic: [u8; 4],
    request_id: Option<u64>,
    response: GetAccountResponseKindRef<'a>,
}

#[derive(Debug, Serialize)]
enum GetAccountResponseKindRef<'a> {
    Accounts(&'a GetAccountsResponse),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountsResponse {
    pub request_id: u64,
    pub working_bank_slot: u64,
    pub results: Vec<GetAccountResult>,
    pub server_timing_us: GetAccountTiming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountTiming {
    pub bank_lookup_us: u64,
    pub encode_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GetAccountResult {
    Missing,
    Unchanged,
    Inline(GetAccountInline),
    TooLarge(GetAccountMetadata),
    Executable(GetAccountMetadata),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountInline {
    pub metadata: GetAccountMetadata,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountMetadata {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: bool,
    pub rent_epoch: u64,
    pub data_len: u64,
    pub freshness_token: GetAccountFreshnessToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetAccountProtocol {
    Current,
    Legacy,
}

#[derive(Debug)]
struct DecodedGetAccountRequest {
    request: GetAccountRequestFrame,
    protocol: GetAccountProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountRequestFrame {
    magic: [u8; 4],
    method_id: u16,
    request_id: u64,
    pubkeys: Vec<[u8; 32]>,
    options: LegacyGetAccountOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountOptions {
    max_inline_data_len: u32,
    inline_token_accounts: bool,
    inline_token_2022_accounts: bool,
    inline_system_accounts: bool,
    metadata_only_executables: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountResponseFrame {
    magic: [u8; 4],
    request_id: Option<u64>,
    response: LegacyGetAccountResponseKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum LegacyGetAccountResponseKind {
    Accounts(LegacyGetAccountsResponse),
    Error(GetAccountErrorFrame),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountsResponse {
    request_id: u64,
    working_bank_slot: u64,
    results: Vec<LegacyGetAccountResult>,
    server_timing_us: GetAccountTiming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum LegacyGetAccountResult {
    Missing,
    Inline(LegacyGetAccountInline),
    TooLarge(LegacyGetAccountMetadata),
    Executable(LegacyGetAccountMetadata),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountInline {
    metadata: LegacyGetAccountMetadata,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyGetAccountMetadata {
    lamports: u64,
    owner: [u8; 32],
    executable: bool,
    rent_epoch: u64,
    data_len: u64,
}

impl From<LegacyGetAccountOptions> for GetAccountOptions {
    fn from(options: LegacyGetAccountOptions) -> Self {
        Self {
            max_inline_data_len: options.max_inline_data_len,
            inline_token_accounts: options.inline_token_accounts,
            inline_token_2022_accounts: options.inline_token_2022_accounts,
            inline_system_accounts: options.inline_system_accounts,
            metadata_only_executables: options.metadata_only_executables,
            full_data_if_changed: false,
        }
    }
}

impl From<LegacyGetAccountRequestFrame> for GetAccountRequestFrame {
    fn from(request: LegacyGetAccountRequestFrame) -> Self {
        Self {
            magic: request.magic,
            method_id: request.method_id,
            request_id: request.request_id,
            pubkeys: request.pubkeys,
            options: request.options.into(),
            known_freshness_tokens: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountErrorFrame {
    pub kind: GetAccountErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GetAccountErrorKind {
    MalformedFrame,
    PayloadTooLarge,
    TooManyAccounts,
    ResponseTooLarge,
    Internal,
}

#[derive(Debug)]
struct DecodeError {
    request_id: Option<u64>,
    message: String,
}

#[derive(Debug)]
struct RequestError {
    kind: GetAccountErrorKind,
    message: String,
    close_connection: bool,
}

fn decode_request(payload: &[u8]) -> Result<DecodedGetAccountRequest, DecodeError> {
    let current_error = match deserialize_frame_exact::<GetAccountRequestFrame>(payload) {
        Ok(request) => {
            validate_request_header(request.magic, request.method_id, request.request_id)?;
            return Ok(DecodedGetAccountRequest {
                request,
                protocol: GetAccountProtocol::Current,
            });
        }
        Err(err) => err,
    };

    match deserialize_frame_exact::<LegacyGetAccountRequestFrame>(payload) {
        Ok(legacy_request) => {
            validate_request_header(
                legacy_request.magic,
                legacy_request.method_id,
                legacy_request.request_id,
            )?;
            Ok(DecodedGetAccountRequest {
                request: legacy_request.into(),
                protocol: GetAccountProtocol::Legacy,
            })
        }
        Err(legacy_error) => Err(DecodeError {
            request_id: None,
            message: format!(
                "failed to decode get account request: current={current_error}; \
                 legacy={legacy_error}"
            ),
        }),
    }
}

fn deserialize_frame_exact<'a, T: Deserialize<'a>>(
    payload: &'a [u8],
) -> Result<T, Box<bincode::ErrorKind>> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(payload)
}

fn validate_request_header(
    magic: [u8; 4],
    method_id: u16,
    request_id: u64,
) -> Result<(), DecodeError> {
    if magic != GET_ACCOUNT_MAGIC {
        return Err(DecodeError {
            request_id: Some(request_id),
            message: "invalid get account request magic".to_string(),
        });
    }
    if method_id != GET_ACCOUNTS_METHOD_ID {
        return Err(DecodeError {
            request_id: Some(request_id),
            message: format!("unsupported get account method_id {method_id}"),
        });
    }

    Ok(())
}

fn process_request<P: GetAccountProvider>(
    request: &GetAccountRequestFrame,
    config: &GetAccountSocketConfig,
    provider: &P,
    total_start: Instant,
) -> Result<GetAccountsResponse, RequestError> {
    if request.pubkeys.len() > config.max_accounts_per_request {
        TOO_MANY_ACCOUNTS_TOTAL.inc();
        return Err(RequestError {
            kind: GetAccountErrorKind::TooManyAccounts,
            message: format!(
                "requested {} accounts, max_accounts_per_request={}",
                request.pubkeys.len(),
                config.max_accounts_per_request
            ),
            close_connection: false,
        });
    }
    if let Some(known_freshness_tokens) = request.known_freshness_tokens.as_ref() {
        if known_freshness_tokens.len() != request.pubkeys.len() {
            MALFORMED_TOTAL.inc();
            return Err(RequestError {
                kind: GetAccountErrorKind::MalformedFrame,
                message: format!(
                    "known_freshness_tokens length {} does not match pubkeys length {}",
                    known_freshness_tokens.len(),
                    request.pubkeys.len()
                ),
                close_connection: false,
            });
        }
    }

    ACCOUNTS_REQUESTED_TOTAL.inc_by(request.pubkeys.len() as u64);
    let effective_max_inline_data_len =
        (request.options.max_inline_data_len as usize).min(config.max_inline_data_len);
    let lookup = provider
        .lookup_accounts(
            &request.pubkeys,
            request.options,
            request.known_freshness_tokens.as_deref(),
            effective_max_inline_data_len,
            config.max_response_bytes,
        )
        .map_err(|err| {
            if err.kind == GetAccountErrorKind::ResponseTooLarge {
                RESPONSE_TOO_LARGE_TOTAL.inc();
            }
            err
        })?;

    LOOKUP_LATENCY_SECONDS.observe(lookup.bank_lookup_us as f64 / 1_000_000.0);
    record_result_metrics(&lookup.results);

    Ok(GetAccountsResponse {
        request_id: request.request_id,
        working_bank_slot: lookup.working_bank_slot,
        results: lookup.results,
        server_timing_us: GetAccountTiming {
            bank_lookup_us: lookup.bank_lookup_us,
            encode_us: 0,
            total_us: elapsed_us(total_start),
        },
    })
}

fn write_accounts_frame(
    stream: &mut UnixStream,
    mut response: GetAccountsResponse,
    total_start: Instant,
    config: &GetAccountSocketConfig,
    protocol: GetAccountProtocol,
) -> io::Result<()> {
    let request_id = response.request_id;

    let encode_start = Instant::now();
    let _ = serialize_accounts_response_frame(&response, protocol)?;
    let encode_us = elapsed_us(encode_start);

    response.server_timing_us.encode_us = encode_us;
    response.server_timing_us.total_us = elapsed_us(total_start);

    let payload = serialize_accounts_response_frame(&response, protocol)?;
    if payload.len() > config.max_response_bytes {
        RESPONSE_TOO_LARGE_TOTAL.inc();
        return write_error_frame(
            stream,
            Some(request_id),
            GetAccountErrorKind::ResponseTooLarge,
            format!(
                "response payload {} exceeds max_response_bytes={}",
                payload.len(),
                config.max_response_bytes
            ),
        );
    }

    RESPONSE_BYTES_TOTAL.inc_by(payload.len() as u64);
    TOTAL_LATENCY_SECONDS.observe(elapsed_us(total_start) as f64 / 1_000_000.0);
    ENCODE_LATENCY_SECONDS.observe(encode_us as f64 / 1_000_000.0);
    write_frame(stream, &payload)
}

fn serialize_accounts_response_frame(
    response: &GetAccountsResponse,
    protocol: GetAccountProtocol,
) -> io::Result<Vec<u8>> {
    match protocol {
        GetAccountProtocol::Current => {
            let frame = GetAccountResponseFrameRef {
                magic: GET_ACCOUNT_MAGIC,
                request_id: Some(response.request_id),
                response: GetAccountResponseKindRef::Accounts(response),
            };
            bincode::serialize(&frame)
                .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))
        }
        GetAccountProtocol::Legacy => {
            let frame = LegacyGetAccountResponseFrame {
                magic: GET_ACCOUNT_MAGIC,
                request_id: Some(response.request_id),
                response: LegacyGetAccountResponseKind::Accounts(legacy_accounts_response(
                    response,
                )?),
            };
            bincode::serialize(&frame)
                .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))
        }
    }
}

fn legacy_accounts_response(
    response: &GetAccountsResponse,
) -> io::Result<LegacyGetAccountsResponse> {
    let results = response
        .results
        .iter()
        .map(legacy_account_result)
        .collect::<io::Result<Vec<_>>>()?;

    Ok(LegacyGetAccountsResponse {
        request_id: response.request_id,
        working_bank_slot: response.working_bank_slot,
        results,
        server_timing_us: response.server_timing_us.clone(),
    })
}

fn legacy_account_result(result: &GetAccountResult) -> io::Result<LegacyGetAccountResult> {
    Ok(match result {
        GetAccountResult::Missing => LegacyGetAccountResult::Missing,
        GetAccountResult::Unchanged => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "legacy get account response cannot encode Unchanged",
            ));
        }
        GetAccountResult::Inline(inline) => {
            LegacyGetAccountResult::Inline(LegacyGetAccountInline {
                metadata: legacy_account_metadata(&inline.metadata),
                data: inline.data.clone(),
            })
        }
        GetAccountResult::TooLarge(metadata) => {
            LegacyGetAccountResult::TooLarge(legacy_account_metadata(metadata))
        }
        GetAccountResult::Executable(metadata) => {
            LegacyGetAccountResult::Executable(legacy_account_metadata(metadata))
        }
    })
}

fn legacy_account_metadata(metadata: &GetAccountMetadata) -> LegacyGetAccountMetadata {
    LegacyGetAccountMetadata {
        lamports: metadata.lamports,
        owner: metadata.owner,
        executable: metadata.executable,
        rent_epoch: metadata.rent_epoch,
        data_len: metadata.data_len,
    }
}

fn write_error_frame(
    stream: &mut UnixStream,
    request_id: Option<u64>,
    kind: GetAccountErrorKind,
    message: String,
) -> io::Result<()> {
    let frame = GetAccountResponseFrame {
        magic: GET_ACCOUNT_MAGIC,
        request_id,
        response: GetAccountResponseKind::Error(GetAccountErrorFrame { kind, message }),
    };
    let payload = bincode::serialize(&frame)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
    write_frame(stream, &payload)
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("frame payload too large: {}", payload.len()),
        )
    })?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(payload)?;
    Ok(())
}

trait GetAccountProvider {
    fn lookup_accounts(
        &self,
        pubkeys: &[[u8; 32]],
        options: GetAccountOptions,
        known_freshness_tokens: Option<&[Option<GetAccountFreshnessToken>]>,
        max_inline_data_len: usize,
        max_response_bytes: usize,
    ) -> Result<ProviderLookup, RequestError>;
}

struct ProviderLookup {
    working_bank_slot: u64,
    results: Vec<GetAccountResult>,
    bank_lookup_us: u64,
}

struct ValidatorGetAccountProvider {
    api: ValidatorTxApi,
}

impl GetAccountProvider for ValidatorGetAccountProvider {
    fn lookup_accounts(
        &self,
        pubkeys: &[[u8; 32]],
        options: GetAccountOptions,
        known_freshness_tokens: Option<&[Option<GetAccountFreshnessToken>]>,
        max_inline_data_len: usize,
        max_response_bytes: usize,
    ) -> Result<ProviderLookup, RequestError> {
        let lookup_start = Instant::now();
        let mut context = WorkingBankCallbackContext {
            results: vec![GetAccountResult::Missing; pubkeys.len()],
            pending_inline_metadata: vec![None; pubkeys.len()],
            known_freshness_tokens,
            options,
            max_inline_data_len,
            max_response_bytes,
            estimated_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE,
            error: None,
        };

        // SAFETY: `pubkeys` is readable for the call and `context` outlives it; the
        // callback only dereferences the context pointer it is handed back.
        let result = unsafe {
            (self.api.get_working_bank_accounts)(
                pubkeys.as_ptr().cast::<u8>(),
                pubkeys.len(),
                Some(working_bank_account_callback),
                (&mut context as *mut WorkingBankCallbackContext<'_>).cast::<c_void>(),
            )
        };

        match result.status {
            WorkingBankAccountsStatus::Success => {}
            WorkingBankAccountsStatus::NotInitialized => {
                return Err(RequestError {
                    kind: GetAccountErrorKind::Internal,
                    message: "working bank account API is not initialized".to_string(),
                    close_connection: true,
                });
            }
            WorkingBankAccountsStatus::InvalidArgument => {
                return Err(RequestError {
                    kind: GetAccountErrorKind::Internal,
                    message: "working bank account API rejected arguments".to_string(),
                    close_connection: true,
                });
            }
            WorkingBankAccountsStatus::BankUnavailable
            | WorkingBankAccountsStatus::BankNotComplete => {
                return Err(RequestError {
                    kind: GetAccountErrorKind::Internal,
                    message: "working bank account API returned an unexpected bank status"
                        .to_string(),
                    close_connection: true,
                });
            }
        }

        if let Some(error) = context.error {
            return Err(error);
        }

        Ok(ProviderLookup {
            working_bank_slot: result.working_bank_slot,
            results: context.results,
            bank_lookup_us: elapsed_us(lookup_start),
        })
    }
}

struct WorkingBankCallbackContext<'a> {
    results: Vec<GetAccountResult>,
    pending_inline_metadata: Vec<Option<GetAccountMetadata>>,
    known_freshness_tokens: Option<&'a [Option<GetAccountFreshnessToken>]>,
    options: GetAccountOptions,
    max_inline_data_len: usize,
    max_response_bytes: usize,
    estimated_response_bytes: usize,
    error: Option<RequestError>,
}

extern "C" fn working_bank_account_callback(
    index: usize,
    view: WorkingBankAccountView,
    user_data: *mut c_void,
) -> u8 {
    if user_data.is_null() {
        return WORKING_BANK_ACCOUNT_SKIP_DATA;
    }
    let context = unsafe { &mut *(user_data.cast::<WorkingBankCallbackContext<'_>>()) };
    if context.error.is_some() {
        return WORKING_BANK_ACCOUNT_ABORT;
    }
    if index >= context.results.len() {
        context.error = Some(RequestError {
            kind: GetAccountErrorKind::Internal,
            message: format!("working bank callback returned out-of-range account index {index}"),
            close_connection: true,
        });
        return WORKING_BANK_ACCOUNT_ABORT;
    };

    let options = context.options;
    let max_inline_data_len = context.max_inline_data_len;

    match classify_working_bank_view(index, view, options, max_inline_data_len, context) {
        Ok(WorkingBankCallbackAction::Final(result)) => {
            context.results[index] = result;
            WORKING_BANK_ACCOUNT_SKIP_DATA
        }
        Ok(WorkingBankCallbackAction::LoadData(metadata)) => {
            context.pending_inline_metadata[index] = Some(metadata);
            WORKING_BANK_ACCOUNT_LOAD_DATA
        }
        Err(err) => {
            context.error = Some(err);
            WORKING_BANK_ACCOUNT_ABORT
        }
    }
}

#[derive(Debug)]
enum WorkingBankCallbackAction {
    Final(GetAccountResult),
    LoadData(GetAccountMetadata),
}

fn classify_working_bank_view(
    index: usize,
    view: WorkingBankAccountView,
    options: GetAccountOptions,
    max_inline_data_len: usize,
    context: &mut WorkingBankCallbackContext<'_>,
) -> Result<WorkingBankCallbackAction, RequestError> {
    match view.status {
        WorkingBankAccountStatus::Missing => {
            reserve_estimated_response_bytes(context, RESULT_MISSING_OVERHEAD_ESTIMATE)?;
            return Ok(WorkingBankCallbackAction::Final(GetAccountResult::Missing));
        }
        WorkingBankAccountStatus::FoundMetadata => {}
        WorkingBankAccountStatus::FoundData => {
            return finish_inline_working_bank_view(index, view, context);
        }
        WorkingBankAccountStatus::DataUnavailable => {
            return Err(RequestError {
                kind: GetAccountErrorKind::Internal,
                message: "working bank account data became unavailable".to_string(),
                close_connection: true,
            });
        }
    }

    let metadata = GetAccountMetadata {
        lamports: view.lamports,
        owner: view.owner,
        executable: view.executable != 0,
        rent_epoch: view.rent_epoch,
        data_len: view.data_len as u64,
        freshness_token: view.last_write_slot,
    };

    if options.metadata_only_executables && metadata.executable {
        reserve_estimated_response_bytes(context, RESULT_METADATA_OVERHEAD_ESTIMATE)?;
        return Ok(WorkingBankCallbackAction::Final(
            GetAccountResult::Executable(metadata),
        ));
    }

    if known_freshness_token_for_index(context.known_freshness_tokens, index)
        == Some(metadata.freshness_token)
    {
        reserve_estimated_response_bytes(context, RESULT_UNCHANGED_OVERHEAD_ESTIMATE)?;
        return Ok(WorkingBankCallbackAction::Final(
            GetAccountResult::Unchanged,
        ));
    }

    if should_inline_account(&metadata, options, max_inline_data_len)
        || should_inline_changed_account(&metadata, options, context.known_freshness_tokens, index)
    {
        reserve_estimated_response_bytes(
            context,
            RESULT_METADATA_OVERHEAD_ESTIMATE.saturating_add(view.data_len),
        )?;
        Ok(WorkingBankCallbackAction::LoadData(metadata))
    } else {
        reserve_estimated_response_bytes(context, RESULT_METADATA_OVERHEAD_ESTIMATE)?;
        Ok(WorkingBankCallbackAction::Final(
            GetAccountResult::TooLarge(metadata),
        ))
    }
}

fn finish_inline_working_bank_view(
    index: usize,
    view: WorkingBankAccountView,
    context: &mut WorkingBankCallbackContext<'_>,
) -> Result<WorkingBankCallbackAction, RequestError> {
    let Some(pending_metadata) = context.pending_inline_metadata.get_mut(index) else {
        unreachable!("index bounds are checked before dispatch");
    };
    let Some(metadata) = pending_metadata.take() else {
        return Err(RequestError {
            kind: GetAccountErrorKind::Internal,
            message: "working bank account data arrived without metadata request".to_string(),
            close_connection: true,
        });
    };

    if metadata.data_len != view.data_len as u64 {
        return Err(RequestError {
            kind: GetAccountErrorKind::Internal,
            message: format!(
                "working bank account data length changed from {} to {}",
                metadata.data_len, view.data_len
            ),
            close_connection: true,
        });
    }

    let data = if view.data_len == 0 {
        Vec::new()
    } else {
        if view.data_ptr.is_null() {
            return Err(RequestError {
                kind: GetAccountErrorKind::Internal,
                message: "working bank account data pointer was null".to_string(),
                close_connection: true,
            });
        }
        unsafe { slice::from_raw_parts(view.data_ptr, view.data_len).to_vec() }
    };

    Ok(WorkingBankCallbackAction::Final(GetAccountResult::Inline(
        GetAccountInline { metadata, data },
    )))
}

fn reserve_estimated_response_bytes(
    context: &mut WorkingBankCallbackContext<'_>,
    additional_bytes: usize,
) -> Result<(), RequestError> {
    let Some(next_estimate) = context
        .estimated_response_bytes
        .checked_add(additional_bytes)
    else {
        return Err(RequestError {
            kind: GetAccountErrorKind::ResponseTooLarge,
            message: "estimated get account response size overflowed".to_string(),
            close_connection: false,
        });
    };

    if next_estimate > context.max_response_bytes {
        return Err(RequestError {
            kind: GetAccountErrorKind::ResponseTooLarge,
            message: format!(
                "estimated response payload {next_estimate} exceeds max_response_bytes={}",
                context.max_response_bytes
            ),
            close_connection: false,
        });
    }

    context.estimated_response_bytes = next_estimate;
    Ok(())
}

fn known_freshness_token_for_index(
    known_freshness_tokens: Option<&[Option<GetAccountFreshnessToken>]>,
    index: usize,
) -> Option<GetAccountFreshnessToken> {
    known_freshness_tokens
        .and_then(|tokens| tokens.get(index))
        .copied()
        .flatten()
}

fn should_inline_changed_account(
    metadata: &GetAccountMetadata,
    options: GetAccountOptions,
    known_freshness_tokens: Option<&[Option<GetAccountFreshnessToken>]>,
    index: usize,
) -> bool {
    options.full_data_if_changed
        && known_freshness_token_for_index(known_freshness_tokens, index)
            != Some(metadata.freshness_token)
}

fn should_inline_account(
    metadata: &GetAccountMetadata,
    options: GetAccountOptions,
    max_inline_data_len: usize,
) -> bool {
    metadata.data_len <= max_inline_data_len as u64
        || (options.inline_token_accounts && metadata.owner == spl_token_interface::id().to_bytes())
        || (options.inline_token_2022_accounts
            && metadata.owner == spl_token_2022_interface::id().to_bytes())
        || (options.inline_system_accounts
            && metadata.owner == solana_system_interface::program::id().to_bytes())
}

fn record_result_metrics(results: &[GetAccountResult]) {
    for result in results {
        match result {
            GetAccountResult::Missing => MISSING_TOTAL.inc(),
            GetAccountResult::Unchanged => UNCHANGED_TOTAL.inc(),
            GetAccountResult::Inline(_) => INLINE_TOTAL.inc(),
            GetAccountResult::TooLarge(_) => TOO_LARGE_TOTAL.inc(),
            GetAccountResult::Executable(_) => EXECUTABLE_TOTAL.inc(),
        }
    }
}

fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros().min(u64::MAX as u128) as u64
}

pub fn register_prometheus_metrics(registry: &Registry) {
    for (name, result) in [
        (
            "vault_mev_get_account_socket_requests_total",
            registry.register(Box::new(REQUESTS_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_accounts_requested_total",
            registry.register(Box::new(ACCOUNTS_REQUESTED_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_missing_total",
            registry.register(Box::new(MISSING_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_inline_total",
            registry.register(Box::new(INLINE_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_unchanged_total",
            registry.register(Box::new(UNCHANGED_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_executable_total",
            registry.register(Box::new(EXECUTABLE_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_too_large_total",
            registry.register(Box::new(TOO_LARGE_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_malformed_total",
            registry.register(Box::new(MALFORMED_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_payload_too_large_total",
            registry.register(Box::new(PAYLOAD_TOO_LARGE_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_too_many_accounts_total",
            registry.register(Box::new(TOO_MANY_ACCOUNTS_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_response_too_large_total",
            registry.register(Box::new(RESPONSE_TOO_LARGE_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_response_bytes_total",
            registry.register(Box::new(RESPONSE_BYTES_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_connections_rejected_total",
            registry.register(Box::new(CONNECTION_REJECTED_TOTAL.clone())),
        ),
        (
            "vault_mev_get_account_socket_lookup_latency_seconds",
            registry.register(Box::new(LOOKUP_LATENCY_SECONDS.clone())),
        ),
        (
            "vault_mev_get_account_socket_encode_latency_seconds",
            registry.register(Box::new(ENCODE_LATENCY_SECONDS.clone())),
        ),
        (
            "vault_mev_get_account_socket_total_latency_seconds",
            registry.register(Box::new(TOTAL_LATENCY_SECONDS.clone())),
        ),
    ] {
        if let Err(err) = result {
            warn!("failed to register prometheus metric {name}: {err}");
        }
    }
}

lazy_static! {
    static ref REQUESTS_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_requests_total",
        "Get account socket request frames received",
    )
    .unwrap();
    static ref ACCOUNTS_REQUESTED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_accounts_requested_total",
        "Accounts requested through the get account socket",
    )
    .unwrap();
    static ref MISSING_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_missing_total",
        "Missing account results returned by the get account socket",
    )
    .unwrap();
    static ref INLINE_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_inline_total",
        "Inline account results returned by the get account socket",
    )
    .unwrap();
    static ref UNCHANGED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_unchanged_total",
        "Unchanged account results returned by the get account socket",
    )
    .unwrap();
    static ref EXECUTABLE_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_executable_total",
        "Executable metadata-only account results returned by the get account socket",
    )
    .unwrap();
    static ref TOO_LARGE_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_too_large_total",
        "Too-large account results returned by the get account socket",
    )
    .unwrap();
    static ref MALFORMED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_malformed_total",
        "Malformed get account socket requests",
    )
    .unwrap();
    static ref PAYLOAD_TOO_LARGE_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_payload_too_large_total",
        "Get account socket requests rejected before decode because the frame was too large",
    )
    .unwrap();
    static ref TOO_MANY_ACCOUNTS_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_too_many_accounts_total",
        "Get account socket requests rejected for too many pubkeys",
    )
    .unwrap();
    static ref RESPONSE_TOO_LARGE_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_response_too_large_total",
        "Get account socket responses rejected because they were too large",
    )
    .unwrap();
    static ref RESPONSE_BYTES_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_response_bytes_total",
        "Total bytes written in get account socket response payloads",
    )
    .unwrap();
    static ref CONNECTION_REJECTED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_get_account_socket_connections_rejected_total",
        "Get account socket connections rejected by the connection limit",
    )
    .unwrap();
    static ref LOOKUP_LATENCY_SECONDS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_get_account_socket_lookup_latency_seconds",
            "Time spent reading accounts from working_bank() for get account socket requests",
        )
        .buckets(vec![
            0.5e-6, 1e-6, 2e-6, 5e-6, 10e-6, 20e-6, 50e-6, 100e-6, 250e-6, 500e-6, 1e-3, 2.5e-3,
            5e-3, 10e-3,
        ]),
    )
    .unwrap();
    static ref ENCODE_LATENCY_SECONDS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_get_account_socket_encode_latency_seconds",
            "Time spent encoding get account socket responses",
        )
        .buckets(vec![
            0.5e-6, 1e-6, 2e-6, 5e-6, 10e-6, 20e-6, 50e-6, 100e-6, 250e-6, 500e-6, 1e-3, 2.5e-3,
            5e-3, 10e-3,
        ]),
    )
    .unwrap();
    static ref TOTAL_LATENCY_SECONDS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_get_account_socket_total_latency_seconds",
            "Total get account socket request handling time",
        )
        .buckets(vec![
            1e-6, 2e-6, 5e-6, 10e-6, 20e-6, 50e-6, 100e-6, 250e-6, 500e-6, 1e-3, 2.5e-3, 5e-3,
            10e-3, 25e-3,
        ]),
    )
    .unwrap();
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::{
            collections::HashMap,
            ptr,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
        },
    };

    #[derive(Clone)]
    struct FakeAccount {
        metadata: GetAccountMetadata,
        data: Vec<u8>,
    }

    struct FakeProvider {
        slot: u64,
        accounts: HashMap<[u8; 32], FakeAccount>,
    }

    impl GetAccountProvider for FakeProvider {
        fn lookup_accounts(
            &self,
            pubkeys: &[[u8; 32]],
            options: GetAccountOptions,
            known_freshness_tokens: Option<&[Option<GetAccountFreshnessToken>]>,
            max_inline_data_len: usize,
            _max_response_bytes: usize,
        ) -> Result<ProviderLookup, RequestError> {
            let results = pubkeys
                .iter()
                .enumerate()
                .map(|(index, pubkey)| {
                    self.accounts
                        .get(pubkey)
                        .map_or(GetAccountResult::Missing, |account| {
                            if options.metadata_only_executables && account.metadata.executable {
                                GetAccountResult::Executable(account.metadata)
                            } else if known_freshness_token_for_index(known_freshness_tokens, index)
                                == Some(account.metadata.freshness_token)
                            {
                                GetAccountResult::Unchanged
                            } else if should_inline_account(
                                &account.metadata,
                                options,
                                max_inline_data_len,
                            ) || should_inline_changed_account(
                                &account.metadata,
                                options,
                                known_freshness_tokens,
                                index,
                            ) {
                                GetAccountResult::Inline(GetAccountInline {
                                    metadata: account.metadata,
                                    data: account.data.clone(),
                                })
                            } else {
                                GetAccountResult::TooLarge(account.metadata)
                            }
                        })
                })
                .collect();
            Ok(ProviderLookup {
                working_bank_slot: self.slot,
                results,
                bank_lookup_us: 7,
            })
        }
    }

    fn account(owner: [u8; 32], executable: bool, data: Vec<u8>) -> FakeAccount {
        account_with_token(owner, executable, data, 10)
    }

    fn account_with_token(
        owner: [u8; 32],
        executable: bool,
        data: Vec<u8>,
        freshness_token: GetAccountFreshnessToken,
    ) -> FakeAccount {
        FakeAccount {
            metadata: GetAccountMetadata {
                lamports: 42,
                owner,
                executable,
                rent_epoch: 3,
                data_len: data.len() as u64,
                freshness_token,
            },
            data,
        }
    }

    #[test]
    fn only_connection_refused_proves_socket_path_is_stale() {
        assert!(is_stale_socket_connect_error(ErrorKind::ConnectionRefused));
        assert!(!is_stale_socket_connect_error(ErrorKind::PermissionDenied));
        assert!(!is_stale_socket_connect_error(ErrorKind::TimedOut));
        assert!(!is_stale_socket_connect_error(ErrorKind::Other));
    }

    fn request(pubkeys: Vec<[u8; 32]>) -> GetAccountRequestFrame {
        GetAccountRequestFrame {
            magic: GET_ACCOUNT_MAGIC,
            method_id: GET_ACCOUNTS_METHOD_ID,
            request_id: 99,
            pubkeys,
            options: GetAccountOptions::default(),
            known_freshness_tokens: None,
        }
    }

    fn request_with_tokens(
        pubkeys: Vec<[u8; 32]>,
        known_freshness_tokens: Vec<Option<GetAccountFreshnessToken>>,
    ) -> GetAccountRequestFrame {
        GetAccountRequestFrame {
            known_freshness_tokens: Some(known_freshness_tokens),
            ..request(pubkeys)
        }
    }

    #[test]
    fn preserves_order_and_duplicates() {
        let first = [1u8; 32];
        let second = [2u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(first, account([7u8; 32], false, vec![1, 2, 3]));
        accounts.insert(second, account([8u8; 32], false, vec![4]));
        let provider = FakeProvider {
            slot: 123,
            accounts,
        };
        let response = process_request(
            &request(vec![second, first, second]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert_eq!(response.working_bank_slot, 123);
        assert!(matches!(response.results[0], GetAccountResult::Inline(_)));
        assert!(matches!(response.results[1], GetAccountResult::Inline(_)));
        assert_eq!(response.results[0], response.results[2]);
    }

    #[test]
    fn unchanged_cached_account_returns_unchanged() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(key, account_with_token([7u8; 32], false, vec![1, 2, 3], 55));
        let provider = FakeProvider { slot: 1, accounts };

        let response = process_request(
            &request_with_tokens(vec![key], vec![Some(55)]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert_eq!(response.results, vec![GetAccountResult::Unchanged]);
    }

    #[test]
    fn changed_large_account_returns_new_token_and_metadata() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(
            key,
            account_with_token([7u8; 32], false, vec![9u8; 2048], 56),
        );
        let provider = FakeProvider { slot: 1, accounts };
        let mut config = GetAccountSocketConfig::default();
        config.max_inline_data_len = 128;

        let response = process_request(
            &request_with_tokens(vec![key], vec![Some(55)]),
            &config,
            &provider,
            Instant::now(),
        )
        .unwrap();

        match &response.results[0] {
            GetAccountResult::TooLarge(metadata) => {
                assert_eq!(metadata.freshness_token, 56);
                assert_eq!(metadata.data_len, 2048);
            }
            other => panic!("expected changed large account metadata, got {other:?}"),
        }
    }

    #[test]
    fn full_data_if_changed_inlines_changed_large_account() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(
            key,
            account_with_token([7u8; 32], false, vec![9u8; 2048], 56),
        );
        let provider = FakeProvider { slot: 1, accounts };
        let mut config = GetAccountSocketConfig::default();
        config.max_inline_data_len = 128;
        let mut request = request_with_tokens(vec![key], vec![Some(55)]);
        request.options.full_data_if_changed = true;

        let response = process_request(&request, &config, &provider, Instant::now()).unwrap();

        match &response.results[0] {
            GetAccountResult::Inline(inline) => {
                assert_eq!(inline.metadata.freshness_token, 56);
                assert_eq!(inline.data, vec![9u8; 2048]);
            }
            other => panic!("expected inline changed account data, got {other:?}"),
        }
    }

    #[test]
    fn missing_and_executable_behavior_ignores_known_tokens() {
        let missing = [1u8; 32];
        let executable = [2u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(
            executable,
            account_with_token([7u8; 32], true, vec![1, 2, 3], 55),
        );
        let provider = FakeProvider { slot: 1, accounts };

        let response = process_request(
            &request_with_tokens(vec![missing, executable], vec![Some(55), Some(55)]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert!(matches!(response.results[0], GetAccountResult::Missing));
        assert!(matches!(
            response.results[1],
            GetAccountResult::Executable(metadata) if metadata.freshness_token == 55
        ));
    }

    #[test]
    fn mixed_duplicate_cached_results_preserve_order() {
        let first = [1u8; 32];
        let second = [2u8; 32];
        let missing = [3u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(first, account_with_token([7u8; 32], false, vec![1], 11));
        accounts.insert(second, account_with_token([8u8; 32], false, vec![2], 22));
        let provider = FakeProvider { slot: 1, accounts };

        let response = process_request(
            &request_with_tokens(
                vec![first, second, first, missing, second],
                vec![Some(11), Some(21), Some(10), Some(99), Some(22)],
            ),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert!(matches!(response.results[0], GetAccountResult::Unchanged));
        assert!(matches!(response.results[1], GetAccountResult::Inline(_)));
        assert!(matches!(response.results[2], GetAccountResult::Inline(_)));
        assert!(matches!(response.results[3], GetAccountResult::Missing));
        assert!(matches!(response.results[4], GetAccountResult::Unchanged));
    }

    #[test]
    fn returns_missing_accounts() {
        let provider = FakeProvider {
            slot: 1,
            accounts: HashMap::new(),
        };
        let response = process_request(
            &request(vec![[9u8; 32]]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert_eq!(response.results, vec![GetAccountResult::Missing]);
    }

    #[test]
    fn empty_request_keeps_working_bank_slot() {
        let provider = FakeProvider {
            slot: 777,
            accounts: HashMap::new(),
        };
        let response = process_request(
            &request(Vec::new()),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert_eq!(response.working_bank_slot, 777);
        assert!(response.results.is_empty());
    }

    #[test]
    fn large_non_special_account_is_metadata_only() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(key, account([3u8; 32], false, vec![5u8; 2048]));
        let provider = FakeProvider { slot: 1, accounts };
        let mut config = GetAccountSocketConfig::default();
        config.max_inline_data_len = 128;
        let response =
            process_request(&request(vec![key]), &config, &provider, Instant::now()).unwrap();

        assert!(matches!(response.results[0], GetAccountResult::TooLarge(_)));
    }

    #[test]
    fn executable_is_metadata_only_when_requested() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(key, account([3u8; 32], true, vec![5u8; 8]));
        let provider = FakeProvider { slot: 1, accounts };
        let response = process_request(
            &request(vec![key]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap();

        assert!(matches!(
            response.results[0],
            GetAccountResult::Executable(_)
        ));
    }

    #[test]
    fn token_account_can_exceed_inline_limit() {
        let key = [1u8; 32];
        let mut accounts = HashMap::new();
        accounts.insert(
            key,
            account(spl_token_interface::id().to_bytes(), false, vec![5u8; 2048]),
        );
        let provider = FakeProvider { slot: 1, accounts };
        let mut config = GetAccountSocketConfig::default();
        config.max_inline_data_len = 128;
        let response =
            process_request(&request(vec![key]), &config, &provider, Instant::now()).unwrap();

        assert!(matches!(response.results[0], GetAccountResult::Inline(_)));
    }

    #[test]
    fn rejects_too_many_accounts() {
        let provider = FakeProvider {
            slot: 1,
            accounts: HashMap::new(),
        };
        let mut config = GetAccountSocketConfig::default();
        config.max_accounts_per_request = 1;
        let err = process_request(
            &request(vec![[1u8; 32], [2u8; 32]]),
            &config,
            &provider,
            Instant::now(),
        )
        .unwrap_err();

        assert_eq!(err.kind, GetAccountErrorKind::TooManyAccounts);
    }

    #[test]
    fn rejects_mismatched_known_freshness_tokens() {
        let provider = FakeProvider {
            slot: 1,
            accounts: HashMap::new(),
        };
        let err = process_request(
            &request_with_tokens(vec![[1u8; 32], [2u8; 32]], vec![Some(1)]),
            &GetAccountSocketConfig::default(),
            &provider,
            Instant::now(),
        )
        .unwrap_err();

        assert_eq!(err.kind, GetAccountErrorKind::MalformedFrame);
        assert!(!err.close_connection);
    }

    #[test]
    fn decodes_magic_and_method() {
        let payload = bincode::serialize(&request(vec![[1u8; 32]])).unwrap();
        assert!(decode_request(&payload).is_ok());

        let mut bad = request(vec![[1u8; 32]]);
        bad.magic = *b"BAD!";
        let payload = bincode::serialize(&bad).unwrap();
        assert!(decode_request(&payload).is_err());

        let mut trailing = bincode::serialize(&request(vec![[1u8; 32]])).unwrap();
        trailing.push(0);
        assert!(decode_request(&trailing).is_err());
    }

    #[test]
    fn decodes_legacy_request_and_writes_legacy_response() {
        let key = [1u8; 32];
        let legacy_request = LegacyGetAccountRequestFrame {
            magic: GET_ACCOUNT_MAGIC,
            method_id: GET_ACCOUNTS_METHOD_ID,
            request_id: 7,
            pubkeys: vec![key],
            options: LegacyGetAccountOptions {
                max_inline_data_len: 1024,
                inline_token_accounts: true,
                inline_token_2022_accounts: true,
                inline_system_accounts: true,
                metadata_only_executables: true,
            },
        };
        let payload = bincode::serialize(&legacy_request).unwrap();
        let decoded = decode_request(&payload).unwrap();
        assert_eq!(decoded.protocol, GetAccountProtocol::Legacy);
        assert_eq!(decoded.request.known_freshness_tokens, None);

        let response = GetAccountsResponse {
            request_id: 7,
            working_bank_slot: 1,
            results: vec![GetAccountResult::TooLarge(GetAccountMetadata {
                lamports: 1,
                owner: [1u8; 32],
                executable: false,
                rent_epoch: 0,
                data_len: 2048,
                freshness_token: 99,
            })],
            server_timing_us: GetAccountTiming {
                bank_lookup_us: 1,
                encode_us: 0,
                total_us: 1,
            },
        };

        let payload =
            serialize_accounts_response_frame(&response, GetAccountProtocol::Legacy).unwrap();
        let frame: LegacyGetAccountResponseFrame = bincode::deserialize(&payload).unwrap();
        match frame.response {
            LegacyGetAccountResponseKind::Accounts(accounts) => {
                assert!(matches!(
                    accounts.results[0],
                    LegacyGetAccountResult::TooLarge(LegacyGetAccountMetadata {
                        data_len: 2048,
                        ..
                    })
                ));
            }
            other => panic!("expected legacy accounts response, got {other:?}"),
        }
    }

    #[test]
    fn current_response_ref_matches_owned_wire_layout() {
        let response = GetAccountsResponse {
            request_id: 8,
            working_bank_slot: 1,
            results: vec![GetAccountResult::TooLarge(GetAccountMetadata {
                lamports: 1,
                owner: [1u8; 32],
                executable: false,
                rent_epoch: 0,
                data_len: 2048,
                freshness_token: 99,
            })],
            server_timing_us: GetAccountTiming {
                bank_lookup_us: 1,
                encode_us: 0,
                total_us: 1,
            },
        };
        let borrowed =
            serialize_accounts_response_frame(&response, GetAccountProtocol::Current).unwrap();
        let owned = bincode::serialize(&GetAccountResponseFrame {
            magic: GET_ACCOUNT_MAGIC,
            request_id: Some(response.request_id),
            response: GetAccountResponseKind::Accounts(response),
        })
        .unwrap();

        assert_eq!(borrowed, owned);
    }

    #[test]
    fn writes_response_too_large_error() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let mut config = GetAccountSocketConfig::default();
        config.max_response_bytes = 64;
        let response = GetAccountsResponse {
            request_id: 55,
            working_bank_slot: 1,
            results: vec![GetAccountResult::Inline(GetAccountInline {
                metadata: GetAccountMetadata {
                    lamports: 1,
                    owner: [1u8; 32],
                    executable: false,
                    rent_epoch: 0,
                    data_len: 512,
                    freshness_token: 1,
                },
                data: vec![7u8; 512],
            })],
            server_timing_us: GetAccountTiming {
                bank_lookup_us: 1,
                encode_us: 0,
                total_us: 1,
            },
        };

        write_accounts_frame(
            &mut server,
            response,
            Instant::now(),
            &config,
            GetAccountProtocol::Current,
        )
        .unwrap();

        let mut len_bytes = [0u8; 4];
        client.read_exact(&mut len_bytes).unwrap();
        let mut payload = vec![0u8; u32::from_le_bytes(len_bytes) as usize];
        client.read_exact(&mut payload).unwrap();
        let frame: GetAccountResponseFrame = bincode::deserialize(&payload).unwrap();

        assert_eq!(frame.request_id, Some(55));
        match frame.response {
            GetAccountResponseKind::Error(error) => {
                assert_eq!(error.kind, GetAccountErrorKind::ResponseTooLarge);
            }
            other => panic!("expected response-too-large error, got {other:?}"),
        }
    }

    #[test]
    fn response_budget_rejects_before_large_inline_copy() {
        let mut context = WorkingBankCallbackContext {
            results: vec![GetAccountResult::Missing],
            pending_inline_metadata: vec![None],
            known_freshness_tokens: None,
            options: GetAccountOptions::default(),
            max_inline_data_len: 1,
            max_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE + 32,
            estimated_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE,
            error: None,
        };
        let view = WorkingBankAccountView {
            status: WorkingBankAccountStatus::FoundMetadata,
            working_bank_slot: 1,
            last_write_slot: 2,
            lamports: 1,
            owner: spl_token_interface::id().to_bytes(),
            executable: 0,
            rent_epoch: 0,
            data_ptr: ptr::null(),
            data_len: 2048,
        };

        let err =
            classify_working_bank_view(0, view, GetAccountOptions::default(), 1, &mut context)
                .unwrap_err();

        assert_eq!(err.kind, GetAccountErrorKind::ResponseTooLarge);
    }

    #[test]
    fn working_bank_callback_aborts_after_terminal_error() {
        let mut context = WorkingBankCallbackContext {
            results: vec![GetAccountResult::Missing],
            pending_inline_metadata: vec![None],
            known_freshness_tokens: None,
            options: GetAccountOptions::default(),
            max_inline_data_len: 1,
            max_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE + 32,
            estimated_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE,
            error: None,
        };
        let user_data = (&mut context as *mut WorkingBankCallbackContext<'_>).cast::<c_void>();
        let view = WorkingBankAccountView {
            status: WorkingBankAccountStatus::FoundMetadata,
            working_bank_slot: 1,
            last_write_slot: 2,
            lamports: 1,
            owner: spl_token_interface::id().to_bytes(),
            executable: 0,
            rent_epoch: 0,
            data_ptr: ptr::null(),
            data_len: 2048,
        };

        assert_eq!(
            working_bank_account_callback(0, view, user_data),
            WORKING_BANK_ACCOUNT_ABORT
        );
        assert_eq!(
            context.error.as_ref().map(|err| err.kind),
            Some(GetAccountErrorKind::ResponseTooLarge)
        );
        assert_eq!(
            working_bank_account_callback(0, view, user_data),
            WORKING_BANK_ACCOUNT_ABORT
        );
    }

    #[test]
    fn working_bank_callback_requests_data_after_inline_metadata() {
        let mut context = WorkingBankCallbackContext {
            results: vec![GetAccountResult::Missing],
            pending_inline_metadata: vec![None],
            known_freshness_tokens: None,
            options: GetAccountOptions::default(),
            max_inline_data_len: 8,
            max_response_bytes: 4096,
            estimated_response_bytes: RESPONSE_FRAME_OVERHEAD_ESTIMATE,
            error: None,
        };
        let user_data = (&mut context as *mut WorkingBankCallbackContext<'_>).cast::<c_void>();
        let metadata_view = WorkingBankAccountView {
            status: WorkingBankAccountStatus::FoundMetadata,
            working_bank_slot: 1,
            last_write_slot: 4,
            lamports: 1,
            owner: [9u8; 32],
            executable: 0,
            rent_epoch: 0,
            data_ptr: ptr::null(),
            data_len: 3,
        };

        assert_eq!(
            working_bank_account_callback(0, metadata_view, user_data),
            WORKING_BANK_ACCOUNT_LOAD_DATA
        );
        assert!(context.pending_inline_metadata[0].is_some());

        let data = [1u8, 2, 3];
        let data_view = WorkingBankAccountView {
            status: WorkingBankAccountStatus::FoundData,
            data_ptr: data.as_ptr(),
            ..metadata_view
        };

        assert_eq!(
            working_bank_account_callback(0, data_view, user_data),
            WORKING_BANK_ACCOUNT_SKIP_DATA
        );
        assert!(context.pending_inline_metadata[0].is_none());
        assert_eq!(
            context.results[0],
            GetAccountResult::Inline(GetAccountInline {
                metadata: GetAccountMetadata {
                    lamports: 1,
                    owner: [9u8; 32],
                    executable: false,
                    rent_epoch: 0,
                    data_len: 3,
                    freshness_token: 4,
                },
                data: data.to_vec(),
            })
        );
    }

    #[test]
    fn idle_client_worker_exits_on_shutdown_flag() {
        let (server, _client) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(CLIENT_IO_POLL_INTERVAL))
            .unwrap();
        let exit = Arc::new(AtomicBool::new(false));
        let worker_exit = Arc::clone(&exit);
        let handle = std::thread::spawn(move || {
            let provider = FakeProvider {
                slot: 1,
                accounts: HashMap::new(),
            };
            handle_client(
                server,
                GetAccountSocketConfig::default(),
                &provider,
                worker_exit,
                None,
            );
        });

        std::thread::sleep(CLIENT_IO_POLL_INTERVAL);
        exit.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }
}
