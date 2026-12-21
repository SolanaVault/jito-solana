//! A bounded kernel-UDP gossip probe, independent of the validator's CRDS view.
//! A throwaway spy identity avoids advertising a temporary socket for the real
//! validator. Discovered records never overwrite canonical gossip ordering.
use {
    crate::{
        contact_info::ContactInfo,
        crds_data::CrdsData,
        crds_gossip_pull::{CrdsFilter, get_max_bloom_filter_bytes},
        crds_value::CrdsValue,
        ping_pong::Pong,
        protocol::{Protocol, deserialize_protocol},
    },
    solana_keypair::{Keypair, signable::Signable},
    solana_net_utils::{SocketAddrSpace, sockets::bind_to},
    solana_packet::PACKET_DATA_SIZE,
    solana_pubkey::Pubkey,
    solana_sanitize::Sanitize,
    solana_signer::Signer,
    solana_time_utils::timestamp,
    std::{
        io,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::{Duration, Instant},
    },
};

const MAX_CONTACT_AGE_MS: u64 = 300_000;
const MAX_RECEIVED_PACKETS: usize = 512;

#[derive(Debug, Default)]
pub struct ProbeDiagnostics {
    advertised_gossip: Option<SocketAddr>,
    pulls_sent: usize,
    packets_received: usize,
    unexpected_source: usize,
    malformed_packets: usize,
    pings_received: usize,
    pongs_sent: usize,
    pull_responses: usize,
    other_values: usize,
    invalid_signature_or_contact: usize,
    wrong_shred_version: usize,
    stale_or_future_contact: usize,
    missing_or_disallowed_endpoint: usize,
}

fn usable_contact(
    value: &CrdsValue,
    peer: &Pubkey,
    shred_version: u16,
    space: SocketAddrSpace,
    diagnostics: &mut ProbeDiagnostics,
) -> Option<ContactInfo> {
    let node = value.contact_info().filter(|node| node.pubkey() == peer);
    let Some(node) = node else {
        diagnostics.other_values = diagnostics.other_values.saturating_add(1);
        return None;
    };
    if value.sanitize().is_err() || !value.verify() {
        diagnostics.invalid_signature_or_contact =
            diagnostics.invalid_signature_or_contact.saturating_add(1);
        return None;
    }
    let now = timestamp();
    if node.shred_version() != shred_version {
        diagnostics.wrong_shred_version = diagnostics.wrong_shred_version.saturating_add(1);
        return None;
    }
    if node.wallclock() > now.saturating_add(60_000)
        || now.saturating_sub(node.wallclock()) > MAX_CONTACT_AGE_MS
    {
        diagnostics.stale_or_future_contact = diagnostics.stale_or_future_contact.saturating_add(1);
        return None;
    }
    if !node
        .alpenglow()
        .is_some_and(|address| space.check(&address))
    {
        diagnostics.missing_or_disallowed_endpoint =
            diagnostics.missing_or_disallowed_endpoint.saturating_add(1);
        return None;
    }
    Some(node.clone())
}

/// Pull a fresh, signed Alpenglow contact for `peer` through an RPC-discovered
/// gossip address. This is a blocking background-worker operation, never a
/// consensus-runtime operation. Packet count, duration, allocation and ping
/// responses are bounded even when the remote endpoint is malicious.
pub fn discover_contact(
    peer: &Pubkey,
    entrypoint: SocketAddr,
    local_ip: IpAddr,
    shred_version: u16,
    space: SocketAddrSpace,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
    diagnostics: &mut ProbeDiagnostics,
) -> io::Result<ContactInfo> {
    *diagnostics = ProbeDiagnostics::default();
    if !space.check(&entrypoint) || !entrypoint.is_ipv4() || !local_ip.is_ipv4() {
        return Err(io::Error::other("unsupported recovery gossip address"));
    }
    let socket = bind_to(Ipv4Addr::UNSPECIFIED.into(), 0)?;
    socket.set_read_timeout(Some(Duration::from_millis(5)))?;
    let keypair = Keypair::new();
    let mut caller = ContactInfo::new(keypair.pubkey(), timestamp(), shred_version);
    let advertised_gossip = SocketAddr::new(local_ip, socket.local_addr()?.port());
    caller
        .set_gossip(advertised_gossip)
        .map_err(io::Error::other)?;
    diagnostics.advertised_gossip = Some(advertised_gossip);
    let caller = CrdsValue::new(CrdsData::ContactInfo(caller), &keypair);
    let filters = CrdsFilter::contact_recovery_filters(get_max_bloom_filter_bytes(&caller));
    if filters.is_empty() {
        return Err(io::Error::other("recovery gossip filter budget exceeded"));
    }
    let requests = filters
        .into_iter()
        .map(|filter| {
            wincode::serialize(&Protocol::PullRequest(filter, caller.clone()))
                .map_err(io::Error::other)
        })
        .collect::<io::Result<Vec<_>>>()?;
    let start = Instant::now();
    let mut next_send = start;
    // Two rounds accommodate the gossip ping/pong admission exchange.
    let mut pulls = requests
        .iter()
        .cycle()
        .take(requests.len().saturating_mul(2));
    let mut buffer = [0u8; PACKET_DATA_SIZE];
    while start.elapsed() < timeout
        && !cancelled()
        && diagnostics.packets_received < MAX_RECEIVED_PACKETS
    {
        if Instant::now() >= next_send
            && let Some(pull) = pulls.next()
        {
            socket.send_to(pull, entrypoint)?;
            diagnostics.pulls_sent = diagnostics.pulls_sent.saturating_add(1);
            next_send = Instant::now() + Duration::from_millis(10);
        }
        let (len, source) = match socket.recv_from(&mut buffer) {
            Ok(packet) => packet,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        diagnostics.packets_received = diagnostics.packets_received.saturating_add(1);
        if source != entrypoint {
            diagnostics.unexpected_source = diagnostics.unexpected_source.saturating_add(1);
            continue;
        }
        let Ok(message) = deserialize_protocol(&buffer[..len]) else {
            diagnostics.malformed_packets = diagnostics.malformed_packets.saturating_add(1);
            continue;
        };
        if message.sanitize().is_err() {
            diagnostics.malformed_packets = diagnostics.malformed_packets.saturating_add(1);
            continue;
        }
        match message {
            Protocol::PingMessage(ping) => {
                diagnostics.pings_received = diagnostics.pings_received.saturating_add(1);
                if diagnostics.pongs_sent < 4 && ping.verify() {
                    let pong =
                        wincode::serialize(&Protocol::PongMessage(Pong::new(&ping, &keypair)))
                            .map_err(io::Error::other)?;
                    socket.send_to(&pong, entrypoint)?;
                    diagnostics.pongs_sent = diagnostics.pongs_sent.saturating_add(1);
                }
            }
            Protocol::PullResponse(_, values) => {
                diagnostics.pull_responses = diagnostics.pull_responses.saturating_add(1);
                for value in values {
                    if let Some(contact) =
                        usable_contact(&value, peer, shred_version, space, diagnostics)
                    {
                        return Ok(contact);
                    }
                }
            }
            _ => (),
        }
    }
    if cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "gossip probe cancelled",
        ));
    }
    if diagnostics.packets_received >= MAX_RECEIVED_PACKETS {
        return Err(io::Error::other("gossip probe packet budget exhausted"));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no fresh signed Alpenglow contact received",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_answers_ping_and_discovers_signed_nonstandard_port() {
        let socket = bind_to(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let gossip = socket.local_addr().unwrap();
        let keypair = Keypair::new();
        let peer = keypair.pubkey();
        let mut node = ContactInfo::new(peer, timestamp(), 42);
        node.set_gossip(gossip).unwrap();
        node.set_alpenglow("127.0.0.1:54321".parse::<SocketAddr>().unwrap())
            .unwrap();
        let signed = CrdsValue::new(CrdsData::ContactInfo(node), &keypair);
        let server = std::thread::spawn(move || {
            let mut buffer = [0; PACKET_DATA_SIZE];
            let mut admitted = false;
            loop {
                let (len, from) = socket.recv_from(&mut buffer).unwrap();
                match deserialize_protocol(&buffer[..len]).unwrap() {
                    Protocol::PullRequest(filter, caller) => {
                        assert!(filter.sanitize().is_ok());
                        assert!(caller.verify());
                        assert_ne!(caller.pubkey(), peer);
                        let response = if admitted {
                            Protocol::PullResponse(peer, vec![signed.clone()])
                        } else {
                            Protocol::PingMessage(crate::ping_pong::Ping::new([7; 32], &keypair))
                        };
                        let bytes = wincode::serialize(&response).unwrap();
                        socket.send_to(&bytes, from).unwrap();
                        if admitted {
                            break;
                        }
                    }
                    Protocol::PongMessage(pong) => {
                        assert!(pong.verify());
                        admitted = true;
                    }
                    message => panic!("unexpected probe packet: {message:?}"),
                }
            }
        });
        let mut diagnostics = ProbeDiagnostics::default();
        let contact = discover_contact(
            &peer,
            gossip,
            gossip.ip(),
            42,
            SocketAddrSpace::Unspecified,
            Duration::from_secs(2),
            || false,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(contact.alpenglow().unwrap().port(), 54321);
        assert!(diagnostics.pulls_sent >= 2);
        assert!(diagnostics.pongs_sent > 0);
        assert_eq!(diagnostics.pull_responses, 1);
        assert!(diagnostics.advertised_gossip.is_some());
        server.join().unwrap();
    }

    #[test]
    fn silent_probe_reports_sent_pulls_without_replies() {
        let socket = bind_to(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut diagnostics = ProbeDiagnostics::default();
        let error = discover_contact(
            &Pubkey::new_unique(),
            addr,
            addr.ip(),
            42,
            SocketAddrSpace::Unspecified,
            Duration::from_millis(100),
            || false,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(diagnostics.pulls_sent > 0);
        assert_eq!(diagnostics.packets_received, 0);
    }

    #[test]
    fn discovery_cancellation_does_not_wait_for_timeout() {
        let socket = bind_to(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
        let addr = socket.local_addr().unwrap();
        let started = Instant::now();
        let mut diagnostics = ProbeDiagnostics::default();
        let error = discover_contact(
            &Pubkey::new_unique(),
            addr,
            addr.ip(),
            42,
            SocketAddrSpace::Unspecified,
            Duration::from_secs(30),
            || true,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(diagnostics.pulls_sent, 0);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn contact_requires_signature_identity_freshness_and_cluster() {
        let keypair = Keypair::new();
        let mut node = ContactInfo::new(keypair.pubkey(), timestamp(), 42);
        node.set_gossip("127.0.0.1:8000".parse::<SocketAddr>().unwrap())
            .unwrap();
        node.set_alpenglow("127.0.0.1:8011".parse::<SocketAddr>().unwrap())
            .unwrap();
        let signed = CrdsValue::new(CrdsData::ContactInfo(node.clone()), &keypair);
        let space = SocketAddrSpace::Unspecified;
        let mut diagnostics = ProbeDiagnostics::default();
        assert!(usable_contact(&signed, &keypair.pubkey(), 42, space, &mut diagnostics).is_some());
        assert!(
            usable_contact(&signed, &Pubkey::new_unique(), 42, space, &mut diagnostics).is_none()
        );
        assert!(usable_contact(&signed, &keypair.pubkey(), 43, space, &mut diagnostics).is_none());
        let wrong_signer = CrdsValue::new(CrdsData::ContactInfo(node.clone()), &Keypair::new());
        assert!(
            usable_contact(
                &wrong_signer,
                &keypair.pubkey(),
                42,
                space,
                &mut diagnostics
            )
            .is_none()
        );
        node.set_wallclock(timestamp().saturating_sub(MAX_CONTACT_AGE_MS + 1));
        let old = CrdsValue::new(CrdsData::ContactInfo(node), &keypair);
        assert!(usable_contact(&old, &keypair.pubkey(), 42, space, &mut diagnostics).is_none());
        assert_eq!(diagnostics.other_values, 1);
        assert_eq!(diagnostics.wrong_shred_version, 1);
        assert_eq!(diagnostics.invalid_signature_or_contact, 1);
        assert_eq!(diagnostics.stale_or_future_contact, 1);
    }
}
