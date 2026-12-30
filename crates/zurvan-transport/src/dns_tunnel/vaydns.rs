use std::time::Duration;

use crate::dns_tunnel::codec::DnsRecordType;
use crate::dns_tunnel::dnstt::{DnsttClientConfig, DnsttServerConfig, DnsttWireMode};
use crate::dns_tunnel::kcp::KcpConfig;
use crate::mux::MuxConfig;

#[derive(Debug, Clone)]
pub struct VayDnsConfig {
    pub domain: String,
    pub key: [u8; 32],
    pub record_type: DnsRecordType,
    pub client_id_size: usize,
    pub max_qname_len: usize,
    pub dnstt_compat: bool,
    pub edns_payload_size: u16,
    pub poll_interval: Duration,
}

impl VayDnsConfig {
    pub fn new(domain: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            domain: domain.into(),
            key,
            record_type: DnsRecordType::Txt,
            client_id_size: 2,
            max_qname_len: 240,
            dnstt_compat: false,
            edns_payload_size: 1232,
            poll_interval: Duration::from_millis(20),
        }
    }

    pub fn wire_mode(&self) -> DnsttWireMode {
        DnsttWireMode::VayDns {
            client_id_size: self.client_id_size,
            record_type: self.record_type,
            max_qname_len: self.max_qname_len,
            dnstt_compat: self.dnstt_compat,
        }
    }

    pub fn into_client_config(self) -> DnsttClientConfig {
        let mode = self.wire_mode();
        DnsttClientConfig {
            domain: self.domain,
            server_pubkey: self.key,
            mode,
            edns_payload_size: self.edns_payload_size,
            poll_interval: self.poll_interval,
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }

    pub fn into_server_config(self) -> DnsttServerConfig {
        let mode = self.wire_mode();
        DnsttServerConfig {
            domain: self.domain,
            server_privkey: self.key,
            mode,
            auto_detect_noiz: false,
            max_response_bytes: 1000,
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }
}
