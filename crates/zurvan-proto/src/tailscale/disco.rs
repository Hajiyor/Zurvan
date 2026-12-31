use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zurvan_common::{Result, ZurvanError};

pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
pub const DISCO_TYPE_PING: u8 = 0x01;
pub const DISCO_TYPE_PONG: u8 = 0x02;
pub const DISCO_TYPE_CALL_ME_MAYBE: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping { tx_id: [u8; 12], node_key: [u8; 32] },
    Pong { tx_id: [u8; 12], src: SocketAddr },
    CallMeMaybe { my_endpoints: Vec<SocketAddr> },
}

pub fn is_disco_packet(raw: &[u8]) -> bool {
    raw.len() >= DISCO_MAGIC.len() + 32 && raw[..6] == DISCO_MAGIC
}

pub fn encode_disco_message(msg: &DiscoMessage) -> Vec<u8> {
    let mut out = BytesMut::new();
    match msg {
        DiscoMessage::Ping { tx_id, node_key } => {
            out.put_u8(DISCO_TYPE_PING);
            out.put_u8(0);
            out.put_slice(tx_id);
            out.put_slice(node_key);
        }
        DiscoMessage::Pong { tx_id, src } => {
            out.put_u8(DISCO_TYPE_PONG);
            out.put_u8(0);
            out.put_slice(tx_id);
            let mut ip16 = [0_u8; 16];
            match src.ip() {
                IpAddr::V4(v4) => {
                    ip16[10] = 0xff;
                    ip16[11] = 0xff;
                    ip16[12..16].copy_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => ip16.copy_from_slice(&v6.octets()),
            }
            out.put_slice(&ip16);
            out.put_u16(src.port());
        }
        DiscoMessage::CallMeMaybe { my_endpoints } => {
            out.put_u8(DISCO_TYPE_CALL_ME_MAYBE);
            out.put_u8(0);
            for ep in my_endpoints {
                let mut ip16 = [0_u8; 16];
                match ep.ip() {
                    IpAddr::V4(v4) => {
                        ip16[10] = 0xff;
                        ip16[11] = 0xff;
                        ip16[12..16].copy_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => ip16.copy_from_slice(&v6.octets()),
                }
                out.put_slice(&ip16);
                out.put_u16(ep.port());
            }
        }
    }
    out.to_vec()
}

pub fn decode_disco_message(raw: &[u8]) -> Result<DiscoMessage> {
    if raw.len() < 2 {
        return Err(ZurvanError::Protocol("DISCO message too short".into()));
    }
    match raw[0] {
        DISCO_TYPE_PING => {
            if raw.len() < 2 + 12 + 32 {
                return Err(ZurvanError::Protocol("DISCO Ping truncated".into()));
            }
            let mut tx_id = [0_u8; 12];
            let mut node_key = [0_u8; 32];
            tx_id.copy_from_slice(&raw[2..14]);
            node_key.copy_from_slice(&raw[14..46]);
            Ok(DiscoMessage::Ping { tx_id, node_key })
        }
        DISCO_TYPE_PONG => {
            if raw.len() < 2 + 12 + 18 {
                return Err(ZurvanError::Protocol("DISCO Pong truncated".into()));
            }
            let mut tx_id = [0_u8; 12];
            tx_id.copy_from_slice(&raw[2..14]);
            let src = decode_ip16_port(&raw[14..32]);
            Ok(DiscoMessage::Pong { tx_id, src })
        }
        DISCO_TYPE_CALL_ME_MAYBE => {
            let body = &raw[2..];
            if !body.len().is_multiple_of(18) {
                return Err(ZurvanError::Protocol(
                    "DISCO CallMeMaybe invalid endpoint alignment".into(),
                ));
            }
            let mut eps = Vec::with_capacity(body.len() / 18);
            for chunk in body.as_chunks::<18>().0 {
                eps.push(decode_ip16_port(chunk));
            }
            Ok(DiscoMessage::CallMeMaybe { my_endpoints: eps })
        }
        other => Err(ZurvanError::Protocol(format!(
            "unknown DISCO message type: {other:#x}"
        ))),
    }
}

fn decode_ip16_port(chunk: &[u8]) -> SocketAddr {
    let mut ip16 = [0_u8; 16];
    ip16.copy_from_slice(&chunk[..16]);
    let port = u16::from_be_bytes([chunk[16], chunk[17]]);
    let ip = if ip16[..10] == [0; 10] && ip16[10] == 0xff && ip16[11] == 0xff {
        IpAddr::V4(Ipv4Addr::new(ip16[12], ip16[13], ip16[14], ip16[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(ip16))
    };
    SocketAddr::new(ip, port)
}

#[derive(Debug, Clone)]
pub struct PeerEndpointState {
    pub direct_addr: Option<SocketAddr>,
    pub rtt: Option<Duration>,
    pub last_pong: Option<Instant>,
    pub home_derp: u16,
}

#[derive(Debug, Default)]
pub struct DiscoEndpointTable {
    peers: HashMap<[u8; 32], PeerEndpointState>,
}

impl DiscoEndpointTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_peer(
        &mut self,
        node_key: [u8; 32],
        home_derp: u16,
        endpoint: Option<SocketAddr>,
    ) {
        self.peers
            .entry(node_key)
            .and_modify(|e| {
                e.home_derp = home_derp;
                if e.direct_addr.is_none() {
                    e.direct_addr = endpoint;
                }
            })
            .or_insert(PeerEndpointState {
                direct_addr: endpoint,
                rtt: None,
                last_pong: None,
                home_derp,
            });
    }

    pub fn record_pong(&mut self, node_key: [u8; 32], addr: SocketAddr, rtt: Duration) {
        let entry = self.peers.entry(node_key).or_insert(PeerEndpointState {
            direct_addr: Some(addr),
            rtt: Some(rtt),
            last_pong: Some(Instant::now()),
            home_derp: 0,
        });
        let better = entry.rtt.is_none_or(|prev| rtt <= prev);
        if better || entry.direct_addr.is_none() {
            entry.direct_addr = Some(addr);
            entry.rtt = Some(rtt);
        }
        entry.last_pong = Some(Instant::now());
    }

    pub fn best_direct_endpoint(
        &self,
        node_key: &[u8; 32],
        max_age: Duration,
    ) -> Option<SocketAddr> {
        let state = self.peers.get(node_key)?;
        if let Some(last) = state.last_pong
            && last.elapsed() > max_age
        {
            return None;
        }
        state.direct_addr
    }

    pub fn home_derp(&self, node_key: &[u8; 32]) -> Option<u16> {
        self.peers.get(node_key).map(|s| s.home_derp)
    }
}
