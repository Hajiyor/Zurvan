use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zurvan_common::{Result, ZurvanError};

const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

pub fn build_sntp_request() -> [u8; 48] {
    let mut pkt = [0_u8; 48];
    pkt[0] = 0x23;
    pkt
}

pub fn parse_sntp_transmit_unix_secs(resp: &[u8]) -> Result<u64> {
    if resp.len() < 48 {
        return Err(ZurvanError::Protocol("SNTP response too short".into()));
    }
    let mode = resp[0] & 0x07;
    if mode != 4 {
        return Err(ZurvanError::Protocol(format!(
            "SNTP unexpected mode: {mode}"
        )));
    }
    let stratum = resp[1];
    if !(1..=15).contains(&stratum) {
        return Err(ZurvanError::Protocol(format!(
            "SNTP invalid stratum: {stratum}"
        )));
    }
    let ntp_secs = u64::from(u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]));
    if ntp_secs == 0 {
        return Err(ZurvanError::Protocol(
            "SNTP transmit timestamp is zero".into(),
        ));
    }
    ntp_secs
        .checked_sub(NTP_UNIX_EPOCH_DELTA)
        .ok_or_else(|| ZurvanError::Protocol("SNTP timestamp before UNIX epoch".into()))
}

#[derive(Debug)]
pub struct NtpService {
    server: String,
    port: u16,
    offset_secs: AtomicI64,
}

impl NtpService {
    pub fn new(server: impl Into<String>, port: u16) -> Self {
        Self {
            server: server.into(),
            port,
            offset_secs: AtomicI64::new(0),
        }
    }

    pub fn offset_secs(&self) -> i64 {
        self.offset_secs.load(Ordering::Relaxed)
    }

    pub async fn sync_once(&self, timeout: Duration) -> Result<i64> {
        let addr_str = format!("{}:{}", self.server, self.port);
        let remote: SocketAddr = tokio::net::lookup_host(&addr_str)
            .await?
            .next()
            .ok_or_else(|| ZurvanError::Other(format!("NTP host resolve failed: {addr_str}")))?;
        let bind_addr = if remote.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
        let req = build_sntp_request();
        sock.send_to(&req, remote).await?;
        let mut resp = [0_u8; 64];
        let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut resp))
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "ntp_sync",
                duration: timeout,
            })??;
        let remote_unix = parse_sntp_transmit_unix_secs(&resp[..n])?;
        let local_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let offset = remote_unix
            .cast_signed()
            .saturating_sub(local_unix.cast_signed());
        self.offset_secs.store(offset, Ordering::Relaxed);
        Ok(offset)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedServiceConfig {
    pub interface: String,
    pub dns_servers: Vec<String>,
    pub domains: Vec<String>,
}

impl ResolvedServiceConfig {
    pub fn build_resolvectl_args(&self) -> Vec<Vec<String>> {
        let mut cmds = Vec::new();
        if !self.dns_servers.is_empty() {
            let mut cmd = vec!["dns".to_owned(), self.interface.clone()];
            cmd.extend(self.dns_servers.iter().cloned());
            cmds.push(cmd);
        }
        if !self.domains.is_empty() {
            let mut cmd = vec!["domain".to_owned(), self.interface.clone()];
            cmd.extend(self.domains.iter().cloned());
            cmds.push(cmd);
        }
        cmds
    }
}
