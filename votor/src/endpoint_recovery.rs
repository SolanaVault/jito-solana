//! Background discovery after identity failures or repeated reward leader handshake
//! timeouts. Configure a comma-separated RPC pool with
//! SOLANA_VOTOR_RECOVERY_RPC_URLS. External discovery is off unless configured.
use {
    agave_votor_transport::{
        PeerListReceiver,
        recovery::{PeerRecovery, RECOVERY_COOLDOWN, RecoveryCandidate, RecoveryTrigger},
    },
    crossbeam_channel::select_biased,
    reqwest::blocking::Client,
    solana_gossip::{
        cluster_info::ClusterInfo,
        contact_info_recovery::{ProbeDiagnostics, discover_contact},
    },
    solana_pubkey::Pubkey,
    std::{
        collections::HashMap,
        io::Read,
        net::SocketAddr,
        sync::Arc,
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    },
    tokio_util::sync::CancellationToken,
};

const MAX_RPC_BYTES: u64 = 2 * 1024 * 1024;
const CANDIDATE_LEASE: Duration = Duration::from_secs(300);

pub struct EndpointRecoveryService {
    thread: JoinHandle<()>,
}

impl EndpointRecoveryService {
    pub fn new(
        cluster: Arc<ClusterInfo>,
        recovery: Arc<PeerRecovery>,
        peers: PeerListReceiver,
        cancel: CancellationToken,
    ) -> Self {
        let urls: Vec<_> = std::env::var("SOLANA_VOTOR_RECOVERY_RPC_URLS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|s| reqwest::Url::parse(s.trim()).ok())
            .filter(|url| matches!(url.scheme(), "https" | "http"))
            .take(4)
            .collect();
        let thread = thread::Builder::new()
            .name("solVotorRecover".into())
            .spawn(move || run(cluster, recovery, peers, cancel, urls))
            .expect("spawn Votor endpoint recovery worker");
        Self { thread }
    }

    pub fn join(self) -> thread::Result<()> {
        self.thread.join()
    }
}

fn run(
    cluster: Arc<ClusterInfo>,
    recovery: Arc<PeerRecovery>,
    peers: PeerListReceiver,
    cancel: CancellationToken,
    urls: Vec<reqwest::Url>,
) {
    if urls.is_empty() {
        info!("Votor endpoint recovery disabled: no configured RPC URLs");
        return;
    }
    let client = match Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            warn!("Votor recovery HTTP initialization failed: {error}");
            return;
        }
    };
    let (requests, leader_requests) = recovery.attach();
    info!(
        "Votor endpoint recovery worker started rpc_count={} cooldown_secs={}",
        urls.len(),
        RECOVERY_COOLDOWN.as_secs()
    );
    let mut views = Vec::new();
    let mut refreshed = None;
    while !cancel.is_cancelled() {
        let request = select_biased! {
            recv(leader_requests) -> request => request,
            recv(requests) -> request => request,
            default(Duration::from_millis(100)) => continue,
        };
        let Ok(request) = request else {
            break;
        };
        let cancelled = || {
            cancel.is_cancelled()
                || !recovery.request_is_current(&request)
                || cluster.id() != request.local_identity
                || request.requested_at.elapsed() >= RECOVERY_COOLDOWN
                || (request.trigger == RecoveryTrigger::HandshakeTimeout && {
                    let peers = peers.borrow();
                    !peers.push_enabled
                        || !peers.upcoming_reward_leaders.contains(&request.peer)
                        || peers.peers.get(&request.peer) != Some(&request.canonical_address)
                })
        };
        if cancelled() {
            continue;
        }
        let started = Instant::now();
        if refreshed.is_none_or(|last: Instant| last.elapsed() >= RECOVERY_COOLDOWN) {
            views.clear();
            for (index, url) in urls.iter().enumerate() {
                if cancel.is_cancelled() || !recovery.request_is_current(&request) {
                    break;
                }
                match rpc_view(&client, url) {
                    Ok(view) => views.push(view),
                    // URLs can contain credentials; report the configured pool index.
                    Err(error) => warn!("Votor recovery RPC {index} failed: {error}"),
                }
            }
            refreshed = recovery.request_is_current(&request).then(Instant::now);
        }
        let mut gossip = Vec::new();
        for view in &views {
            if let Some(address) = view.get(&request.peer)
                && cluster.socket_addr_space().check(address)
                && !gossip.contains(address)
            {
                gossip.push(*address);
            }
        }
        let local_ip = cluster.my_contact_info().gossip().map(|a| a.ip());
        let mut reason = match (local_ip, gossip.is_empty()) {
            (None, _) => "local_gossip_unavailable",
            (_, true) => "no_rpc_gossip_address",
            _ => "no_signed_contact",
        };
        let mut found = false;
        for address in gossip.into_iter().take(2) {
            let Some(local_ip) = local_ip.filter(|_| !cancelled()) else {
                break;
            };
            let mut diagnostics = ProbeDiagnostics::default();
            let contact = discover_contact(
                &request.peer,
                address,
                local_ip,
                cluster.my_shred_version(),
                *cluster.socket_addr_space(),
                Duration::from_secs(3),
                cancelled,
                &mut diagnostics,
            );
            if let Ok(contact) = contact {
                let endpoint = contact
                    .alpenglow()
                    .expect("discovery validates Alpenglow socket");
                if endpoint == request.failed_address {
                    if reason == "no_signed_contact" {
                        reason = "unchanged_endpoint";
                    }
                } else if !cancelled() {
                    found = recovery.publish(RecoveryCandidate {
                        request,
                        address: endpoint,
                        expires_at: Instant::now()
                            .checked_add(CANDIDATE_LEASE)
                            .expect("bounded recovery lease"),
                    });
                    if found {
                        reason = "alternate_endpoint";
                        break;
                    }
                    reason = "candidate_queue_full";
                }
            }
        }
        if !found && cancelled() {
            reason = "cancelled";
        }
        solana_metrics::datapoint_info!(
            "votor_endpoint_recovery",
            (
                "status",
                if found { "candidate" } else { "unresolved" },
                String
            ),
            ("trigger", request.trigger.as_str(), String),
            ("reason", reason, String),
            ("duration_ms", started.elapsed().as_millis() as i64, i64)
        );
    }
}

fn rpc_view(client: &Client, url: &reqwest::Url) -> Result<HashMap<Pubkey, SocketAddr>, String> {
    let response = client
        .post(url.clone())
        .json(&serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"getClusterNodes"}))
        .send()
        .map_err(|_| "request failed".to_string())?
        .error_for_status()
        .map_err(|_| "HTTP status error".to_string())?;
    let mut bytes = Vec::new();
    response
        .take(MAX_RPC_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "response read failed".to_string())?;
    if bytes.len() as u64 > MAX_RPC_BYTES {
        return Err("response exceeded size limit".into());
    }
    parse_rpc_view(&bytes)
}

fn parse_rpc_view(bytes: &[u8]) -> Result<HashMap<Pubkey, SocketAddr>, String> {
    let json: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid JSON response".to_string())?;
    let rows = json
        .get("result")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing getClusterNodes result")?;
    let mut result = HashMap::new();
    for row in rows.iter().take(10_000) {
        if let (Some(peer), Some(gossip)) = (
            row.get("pubkey").and_then(|p| p.as_str()),
            row.get("gossip").and_then(|p| p.as_str()),
        ) && let (Ok(peer), Ok(gossip)) = (peer.parse(), gossip.parse())
        {
            result.insert(peer, gossip);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_reply(body: Vec<u8>, status: &'static str) -> (reqwest::Url, JoinHandle<()>) {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut request = vec![0; length];
            reader.read_exact(&mut request).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["method"], "getClusterNodes");
            let stream = reader.get_mut();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            // The caller may reject HTTP status before reading the body.
            let _ = stream.write_all(&body);
        });
        (url, thread)
    }

    #[test]
    fn rpc_http_errors_and_oversized_responses_are_bounded() {
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        for (body, status) in [
            (br#"{"result":[]}"#.to_vec(), "200 OK"),
            (br#"{"error":{"code":-32601}}"#.to_vec(), "200 OK"),
            (Vec::new(), "503 Service Unavailable"),
            (vec![b' '; MAX_RPC_BYTES as usize + 1], "200 OK"),
        ] {
            let succeeds = body == br#"{"result":[]}"#;
            let (url, server) = http_reply(body, status);
            assert_eq!(rpc_view(&client, &url).is_ok(), succeeds);
            server.join().unwrap();
        }
    }

    #[test]
    fn rpc_candidates_are_gossip_sockets_and_need_a_valid_identity() {
        let peer = Pubkey::new_unique();
        let value = serde_json::json!({"result":[
            {"pubkey":peer.to_string(), "gossip":"127.0.0.1:8000", "tpuVote":"127.0.0.1:9001"},
            {"pubkey":"invalid", "gossip":"127.0.0.1:8000"}
        ]});
        let view = parse_rpc_view(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(view.len(), 1);
        assert_eq!(view[&peer], "127.0.0.1:8000".parse().unwrap());
        assert!(parse_rpc_view(br#"{"error":{"code":-32601}}"#).is_err());
    }
}
