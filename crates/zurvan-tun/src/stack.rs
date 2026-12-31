use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use zurvan_common::{ProxyStream, Result, ZurvanError};

use crate::packet::{
    IcmpPacketView, ParsedPacket, TcpPacketView, UdpPacketView, build_icmp_echo_reply,
    build_syn_ack_options, build_tcp_packet, build_tcp_packet_with_options, build_tcp_sack_option,
    build_udp_packet, parse_ip_packet_with_sack, tcp_flags,
};

const MAX_OOO_SEGMENTS: usize = 256;

const MAX_UNACKED_SEGMENTS: usize = 2048;

const MAX_TCP_WINDOW: u32 = 4 * 1024 * 1024;

const SERVER_WSCALE_SHIFT: u8 = 6;

const DEFAULT_TCP_RTO: Duration = Duration::from_millis(200);

const MAX_TCP_RTO: Duration = Duration::from_secs(8);

const MAX_TCP_RETRIES: u8 = 6;

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

static NEXT_ISN: AtomicU32 = AtomicU32::new(0x1000_0000);

fn next_server_isn() -> u32 {
    NEXT_ISN.fetch_add(64_000, Ordering::Relaxed)
}

fn is_non_routable_tun_dest(ip: IpAddr, broadcast_v4: Option<Ipv4Addr>) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_link_local()
                || broadcast_v4.is_some_and(|b| v4 == b)
        }
        IpAddr::V6(v6) => {
            v6.is_multicast() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn compute_advertised_window(avail_bytes: usize, use_wscale: bool) -> u16 {
    let scaled = if use_wscale {
        avail_bytes >> SERVER_WSCALE_SHIFT
    } else {
        avail_bytes
    };
    u16::try_from(scaled.min(usize::from(u16::MAX))).unwrap_or(u16::MAX)
}

fn rto_for_retry(base_rto: Duration, retries: u8) -> Duration {
    let shift = retries.min(6);
    base_rto.saturating_mul(1_u32 << shift).min(MAX_TCP_RTO)
}

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() < 0
}

#[inline]
const fn seq_le(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() <= 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

#[derive(Debug, Clone, Copy)]
pub struct TunStackConfig {
    pub max_tcp_flows: usize,

    pub max_udp_flows: usize,

    pub tcp_idle_timeout: Duration,

    pub udp_idle_timeout: Duration,

    pub tcp_mss: usize,

    pub broadcast_v4: Option<Ipv4Addr>,
}

impl Default for TunStackConfig {
    fn default() -> Self {
        Self {
            max_tcp_flows: 16_384,
            max_udp_flows: 16_384,
            tcp_idle_timeout: Duration::from_secs(120),
            udp_idle_timeout: Duration::from_secs(60),
            tcp_mss: 1440,
            broadcast_v4: None,
        }
    }
}

#[derive(Debug)]
struct UnackedSegment {
    seq_start: u32,
    seq_end: u32,
    packet: Bytes,
    sent_at: Instant,
    retries: u8,
    sacked: bool,
}

#[derive(Debug)]
struct TcpFlowState {
    to_app_tx: Option<mpsc::Sender<Bytes>>,
    initial_server_seq: u32,
    server_seq: Arc<AtomicU32>,
    client_ack: Arc<AtomicU32>,
    peer_ack: Arc<AtomicU32>,
    peer_window: Arc<AtomicU32>,
    peer_wscale: u8,
    peer_wscale_enabled: bool,
    negotiated_mss: u16,
    peer_rst: Arc<AtomicBool>,
    advertised_zero_window: Arc<AtomicBool>,
    write_waker: Arc<StdMutex<Option<Waker>>>,
    ooo_segments: BTreeMap<u32, Bytes>,
    unacked: Arc<StdMutex<VecDeque<UnackedSegment>>>,
    last_peer_ack: u32,
    dup_ack_count: u8,
    fin_seq: Option<u32>,
    fin_acked: bool,
    last_active: Instant,
}

#[derive(Debug)]
struct UdpFlowState {
    to_app_tx: mpsc::Sender<Bytes>,
    last_active: Instant,
}

#[derive(Debug)]
pub struct TunTcpStream {
    key: FlowKey,
    rx: mpsc::Receiver<Bytes>,
    pending_read: BytesMut,
    egress_tx: PollSender<Bytes>,
    server_seq: Arc<AtomicU32>,
    client_ack: Arc<AtomicU32>,
    peer_ack: Arc<AtomicU32>,
    peer_window: Arc<AtomicU32>,
    peer_rst: Arc<AtomicBool>,
    peer_wscale_enabled: bool,
    advertised_zero_window: Arc<AtomicBool>,
    write_waker: Arc<StdMutex<Option<Waker>>>,
    unacked: Arc<StdMutex<VecDeque<UnackedSegment>>>,
    tcp_mss: usize,
    flows: Arc<DashMap<FlowKey, TcpFlowState>>,
    fin_sent: bool,
    shutdown_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl TunTcpStream {
    pub const fn peer_addr(&self) -> SocketAddr {
        self.key.src
    }

    pub const fn target_addr(&self) -> SocketAddr {
        self.key.dst
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        self.flows.remove(&self.key);
    }
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.pending_read.is_empty() {
            let take = self.pending_read.len().min(buf.remaining());
            let chunk = self.pending_read.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => {
                if self.advertised_zero_window.swap(false, Ordering::AcqRel) {
                    let seq = self.server_seq.load(Ordering::Acquire);
                    let ack = self.client_ack.load(Ordering::Acquire);
                    let avail_bytes = self.rx.capacity().saturating_mul(self.tcp_mss);
                    let adv_window =
                        compute_advertised_window(avail_bytes, self.peer_wscale_enabled);
                    if let Ok(pkt) = build_tcp_packet(
                        self.key.dst,
                        self.key.src,
                        seq,
                        ack,
                        tcp_flags::ACK,
                        adv_window,
                        &[],
                    ) && let Some(tx) = self.egress_tx.get_ref()
                    {
                        let _ = tx.try_send(pkt.freeze());
                    }
                }
                if bytes.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.pending_read.extend_from_slice(&bytes[take..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                if self.peer_rst.load(Ordering::Acquire) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "TUN TCP connection reset by peer",
                    )))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            Poll::Pending => {
                if self.peer_rst.load(Ordering::Acquire) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "TUN TCP connection reset by peer",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    #[allow(clippy::too_many_lines)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.peer_rst.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "TUN TCP connection reset by peer",
            )));
        }

        let calc_avail = |this: &Self| -> Option<usize> {
            let cur_seq = this.server_seq.load(Ordering::Acquire);
            let acked = this.peer_ack.load(Ordering::Acquire);
            let win = this.peer_window.load(Ordering::Acquire).min(MAX_TCP_WINDOW);
            let in_flight = cur_seq.wrapping_sub(acked);
            let unacked_full = this
                .unacked
                .lock()
                .is_ok_and(|q| q.len() >= MAX_UNACKED_SEGMENTS);
            if unacked_full || in_flight >= win {
                None
            } else {
                Some((win - in_flight) as usize)
            }
        };

        let avail = if let Some(n) = calc_avail(&self) {
            n
        } else {
            if let Ok(mut w) = self.write_waker.lock() {
                *w = Some(cx.waker().clone());
            }
            if self.peer_rst.load(Ordering::Acquire) {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "TUN TCP connection reset by peer",
                )));
            }
            if let Some(n) = calc_avail(&self) {
                n
            } else {
                return Poll::Pending;
            }
        };

        match self.egress_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "TUN egress channel closed",
                )));
            }
            Poll::Ready(Ok(())) => {}
        }

        let chunk_len = buf.len().min(self.tcp_mss).min(avail);
        let seq = self.server_seq.load(Ordering::Acquire);
        let ack = self.client_ack.load(Ordering::Acquire);
        let adv_window = compute_advertised_window(
            self.rx.capacity().saturating_mul(self.tcp_mss),
            self.peer_wscale_enabled,
        );
        let pkt = match build_tcp_packet(
            self.key.dst,
            self.key.src,
            seq,
            ack,
            tcp_flags::ACK | tcp_flags::PSH,
            adv_window,
            &buf[..chunk_len],
        ) {
            Ok(p) => p.freeze(),
            Err(err) => {
                self.egress_tx.abort_send();
                return Poll::Ready(Err(std::io::Error::other(err.to_string())));
            }
        };

        if self.egress_tx.send_item(pkt.clone()).is_err() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TUN egress channel closed",
            )));
        }
        let seq_end = seq.wrapping_add(chunk_len as u32);
        self.server_seq.store(seq_end, Ordering::Release);
        if let Some(mut entry) = self.flows.get_mut(&self.key) {
            entry.last_active = Instant::now();
        }
        if let Ok(mut q) = self.unacked.lock() {
            q.push_back(UnackedSegment {
                seq_start: seq,
                seq_end,
                packet: pkt,
                sent_at: Instant::now(),
                retries: 0,
                sacked: false,
            });
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.fin_sent {
            if !self.peer_rst.load(Ordering::Acquire) {
                let has_unacked = self.unacked.lock().is_ok_and(|q| !q.is_empty());
                if has_unacked {
                    let deadline = self.shutdown_deadline.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT))
                    });
                    if deadline.as_mut().poll(cx).is_pending() {
                        if let Ok(mut w) = self.write_waker.lock() {
                            *w = Some(cx.waker().clone());
                        }
                        if !self.peer_rst.load(Ordering::Acquire)
                            && self.unacked.lock().is_ok_and(|q| !q.is_empty())
                        {
                            return Poll::Pending;
                        }
                    }
                }
            }
            self.shutdown_deadline = None;
            match self.egress_tx.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    self.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) => {}
            }
            self.fin_sent = true;
            let seq = self.server_seq.load(Ordering::Acquire);
            let ack = self.client_ack.load(Ordering::Acquire);
            let adv_window = compute_advertised_window(
                self.rx.capacity().saturating_mul(self.tcp_mss),
                self.peer_wscale_enabled,
            );
            if let Ok(pkt) = build_tcp_packet(
                self.key.dst,
                self.key.src,
                seq,
                ack,
                tcp_flags::FIN | tcp_flags::ACK,
                adv_window,
                &[],
            ) {
                let seq_end = seq.wrapping_add(1);
                self.server_seq.store(seq_end, Ordering::Release);
                let frozen = pkt.freeze();
                let _ = self.egress_tx.send_item(frozen.clone());
                if let Ok(mut q) = self.unacked.lock() {
                    q.push_back(UnackedSegment {
                        seq_start: seq,
                        seq_end,
                        packet: frozen,
                        sent_at: Instant::now(),
                        retries: 0,
                        sacked: false,
                    });
                }
            } else {
                self.egress_tx.abort_send();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for TunTcpStream {}

#[derive(Debug)]
pub struct TunUdpSession {
    key: FlowKey,
    rx: mpsc::Receiver<Bytes>,
    egress_tx: mpsc::Sender<Bytes>,
    flows: Arc<DashMap<FlowKey, UdpFlowState>>,
}

impl TunUdpSession {
    pub const fn peer_addr(&self) -> SocketAddr {
        self.key.src
    }

    pub const fn target_addr(&self) -> SocketAddr {
        self.key.dst
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    pub async fn send_reply(&self, payload: &[u8]) -> Result<()> {
        let pkt = build_udp_packet(self.key.dst, self.key.src, payload)?;
        self.egress_tx
            .send(pkt.freeze())
            .await
            .map_err(|_| ZurvanError::Closed("TUN egress closed"))
    }
}

impl Drop for TunUdpSession {
    fn drop(&mut self) {
        self.flows.remove(&self.key);
    }
}

#[derive(Debug)]
pub struct TunNetStack {
    config: TunStackConfig,
    tcp_flows: Arc<DashMap<FlowKey, TcpFlowState>>,
    udp_flows: Arc<DashMap<FlowKey, UdpFlowState>>,
    new_tcp_tx: mpsc::Sender<TunTcpStream>,
    new_udp_tx: mpsc::Sender<TunUdpSession>,
    egress_tx: mpsc::Sender<Bytes>,
}

#[derive(Debug)]
pub struct TunStackChannels {
    pub tcp_accept: mpsc::Receiver<TunTcpStream>,
    pub udp_accept: mpsc::Receiver<TunUdpSession>,
    pub egress_packets: mpsc::Receiver<Bytes>,
}

impl TunNetStack {
    pub fn new(config: TunStackConfig) -> (Self, TunStackChannels) {
        let (new_tcp_tx, tcp_accept) = mpsc::channel(1024);
        let (new_udp_tx, udp_accept) = mpsc::channel(1024);
        let (egress_tx, egress_packets) = mpsc::channel(8192);
        (
            Self {
                config,
                tcp_flows: Arc::new(DashMap::new()),
                udp_flows: Arc::new(DashMap::new()),
                new_tcp_tx,
                new_udp_tx,
                egress_tx,
            },
            TunStackChannels {
                tcp_accept,
                udp_accept,
                egress_packets,
            },
        )
    }

    pub fn active_tcp_flows(&self) -> usize {
        self.tcp_flows.len()
    }

    pub fn active_udp_flows(&self) -> usize {
        self.udp_flows.len()
    }

    pub fn ingest_packet(&self, raw: &[u8]) -> Result<()> {
        let (parsed, sack_blocks) = parse_ip_packet_with_sack(raw)?;
        match parsed {
            ParsedPacket::Tcp(seg) => self.handle_tcp(seg, &sack_blocks),
            ParsedPacket::Udp(dgram) => self.handle_udp(dgram),
            ParsedPacket::Icmp(icmp) => self.handle_icmp(icmp),
        }
    }

    fn handle_icmp(&self, icmp: IcmpPacketView<'_>) -> Result<()> {
        if is_non_routable_tun_dest(icmp.dst, self.config.broadcast_v4) {
            return Ok(());
        }
        let is_echo_req = matches!(
            (icmp.src, icmp.icmp_type, icmp.code),
            (IpAddr::V4(_), 8, 0) | (IpAddr::V6(_), 128, 0)
        );
        if is_echo_req {
            let reply = build_icmp_echo_reply(icmp.dst, icmp.src, icmp.id, icmp.seq, icmp.payload)?;
            let _ = self.egress_tx.try_send(reply.freeze());
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_tcp(&self, seg: TcpPacketView<'_>, sack_blocks: &[(u32, u32)]) -> Result<()> {
        if is_non_routable_tun_dest(seg.dst.ip(), self.config.broadcast_v4) {
            return Ok(());
        }
        let key = FlowKey {
            src: seg.src,
            dst: seg.dst,
        };
        let now = Instant::now();

        if (seg.flags & tcp_flags::RST) != 0 {
            let rst_valid = self.tcp_flows.get(&key).is_some_and(|flow| {
                let expected = flow.client_ack.load(Ordering::Acquire);
                let win = flow
                    .to_app_tx
                    .as_ref()
                    .map_or(65_535_u32, |tx| {
                        (tx.capacity() * usize::from(flow.negotiated_mss)) as u32
                    })
                    .max(65_535);
                seg.seq.wrapping_sub(expected) <= win
            });
            if rst_valid && let Some((_, flow)) = self.tcp_flows.remove(&key) {
                flow.peer_rst.store(true, Ordering::Release);
                if let Ok(mut w) = flow.write_waker.lock()
                    && let Some(waker) = w.take()
                {
                    waker.wake();
                }
            }
            return Ok(());
        }

        if (seg.flags & tcp_flags::SYN) != 0 && (seg.flags & tcp_flags::ACK) == 0 {
            if let Some(mut existing) = self.tcp_flows.get_mut(&key) {
                existing.last_active = now;
                let opts = build_syn_ack_options(
                    existing.negotiated_mss,
                    existing.peer_wscale_enabled.then_some(SERVER_WSCALE_SHIFT),
                );
                let syn_ack = build_tcp_packet_with_options(
                    key.dst,
                    key.src,
                    existing.initial_server_seq,
                    existing.client_ack.load(Ordering::Acquire),
                    tcp_flags::SYN | tcp_flags::ACK,
                    65_535,
                    &opts,
                    &[],
                )?;
                let _ = self.egress_tx.try_send(syn_ack.freeze());
                return Ok(());
            }
            if self.tcp_flows.len() >= self.config.max_tcp_flows {
                self.prune_stale_flows(now);
                if self.tcp_flows.len() >= self.config.max_tcp_flows {
                    return Err(ZurvanError::LimitExceeded(
                        "TUN TCP flow table capacity reached".into(),
                    ));
                }
            }
            let (to_app_tx, to_app_rx) = mpsc::channel(1024);
            let initial_server_seq = next_server_isn();
            let client_ack_num = seg.seq.wrapping_add(1);
            let initial_peer_ack = initial_server_seq.wrapping_add(1);
            let server_seq = Arc::new(AtomicU32::new(initial_peer_ack));
            let client_ack = Arc::new(AtomicU32::new(client_ack_num));
            let peer_ack = Arc::new(AtomicU32::new(initial_peer_ack));
            let negotiated_mss_usize = seg.mss.map_or(self.config.tcp_mss, |m| {
                usize::from(m).clamp(536, self.config.tcp_mss)
            });
            let negotiated_mss = u16::try_from(negotiated_mss_usize).unwrap_or(1440);
            let peer_wscale_enabled = seg.wscale.is_some();
            let peer_wscale = seg.wscale.unwrap_or(0).min(14);
            let syn_opts = build_syn_ack_options(
                negotiated_mss,
                peer_wscale_enabled.then_some(SERVER_WSCALE_SHIFT),
            );
            let initial_win = u32::from(seg.window).clamp(16_384, 65_535);
            let peer_window = Arc::new(AtomicU32::new(initial_win));
            let peer_rst = Arc::new(AtomicBool::new(false));
            let advertised_zero_window = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(StdMutex::new(None));

            let syn_ack = build_tcp_packet_with_options(
                key.dst,
                key.src,
                initial_server_seq,
                client_ack_num,
                tcp_flags::SYN | tcp_flags::ACK,
                65_535,
                &syn_opts,
                &[],
            )?
            .freeze();

            let unacked = Arc::new(StdMutex::new(VecDeque::new()));
            let stream = TunTcpStream {
                key,
                rx: to_app_rx,
                pending_read: BytesMut::new(),
                egress_tx: PollSender::new(self.egress_tx.clone()),
                server_seq: Arc::clone(&server_seq),
                client_ack: Arc::clone(&client_ack),
                peer_ack: Arc::clone(&peer_ack),
                peer_window: Arc::clone(&peer_window),
                peer_rst: Arc::clone(&peer_rst),
                peer_wscale_enabled,
                advertised_zero_window: Arc::clone(&advertised_zero_window),
                write_waker: Arc::clone(&write_waker),
                unacked: Arc::clone(&unacked),
                tcp_mss: negotiated_mss_usize,
                flows: Arc::clone(&self.tcp_flows),
                fin_sent: false,
                shutdown_deadline: None,
            };

            self.tcp_flows.insert(
                key,
                TcpFlowState {
                    to_app_tx: Some(to_app_tx),
                    initial_server_seq,
                    server_seq,
                    client_ack,
                    peer_ack,
                    peer_window,
                    peer_wscale,
                    peer_wscale_enabled,
                    negotiated_mss,
                    peer_rst,
                    advertised_zero_window,
                    write_waker,
                    ooo_segments: BTreeMap::new(),
                    unacked: Arc::clone(&unacked),
                    last_peer_ack: initial_peer_ack,
                    dup_ack_count: 0,
                    fin_seq: None,
                    fin_acked: false,
                    last_active: now,
                },
            );

            let Ok(permit) = self.new_tcp_tx.try_reserve() else {
                self.tcp_flows.remove(&key);
                if let Ok(rst) = build_tcp_packet(
                    key.dst,
                    key.src,
                    0,
                    client_ack_num,
                    tcp_flags::RST | tcp_flags::ACK,
                    0,
                    &[],
                ) {
                    let _ = self.egress_tx.try_send(rst.freeze());
                }
                return Ok(());
            };

            if let Ok(mut q) = unacked.lock() {
                q.push_back(UnackedSegment {
                    seq_start: initial_server_seq,
                    seq_end: initial_peer_ack,
                    packet: syn_ack.clone(),
                    sent_at: now,
                    retries: 0,
                    sacked: false,
                });
            }
            let _ = self.egress_tx.try_send(syn_ack);
            permit.send(stream);
            return Ok(());
        }

        if let Some(mut entry) = self.tcp_flows.get_mut(&key) {
            entry.last_active = now;

            if (seg.flags & tcp_flags::ACK) != 0 {
                let mut retransmit_pkt: Option<Bytes> = None;
                let mut should_wake = false;
                let server_seq_now = entry.server_seq.load(Ordering::Acquire);
                let ack_in_range =
                    seq_le(entry.last_peer_ack, seg.ack) && seq_le(seg.ack, server_seq_now);
                if ack_in_range {
                    let scaled_win =
                        (u32::from(seg.window) << entry.peer_wscale).min(MAX_TCP_WINDOW);
                    let old_win = entry.peer_window.swap(scaled_win, Ordering::AcqRel);
                    if scaled_win > old_win {
                        should_wake = true;
                    }
                    let unacked_ref = Arc::clone(&entry.unacked);
                    if let Ok(mut q) = unacked_ref.lock() {
                        while let Some(front) = q.front() {
                            if seq_le(front.seq_end, seg.ack) {
                                q.pop_front();
                                should_wake = true;
                            } else {
                                break;
                            }
                        }
                        if !sack_blocks.is_empty() && !q.is_empty() {
                            for unacked_seg in q.iter_mut() {
                                if !unacked_seg.sacked
                                    && sack_blocks.iter().any(|&(left, right)| {
                                        seq_lt(left, right)
                                            && seq_le(entry.last_peer_ack, left)
                                            && seq_le(right, server_seq_now)
                                            && seq_le(left, unacked_seg.seq_start)
                                            && seq_le(unacked_seg.seq_end, right)
                                    })
                                {
                                    unacked_seg.sacked = true;
                                }
                            }
                        }
                        if seg.payload.is_empty() && !q.is_empty() && seg.ack == entry.last_peer_ack
                        {
                            entry.dup_ack_count = entry.dup_ack_count.saturating_add(1);
                            if entry.dup_ack_count == 3
                                && let Some(oldest) = q.iter_mut().find(|s| !s.sacked)
                            {
                                oldest.sent_at = now;
                                retransmit_pkt = Some(oldest.packet.clone());
                                entry.dup_ack_count = 0;
                            }
                        } else if seq_lt(entry.last_peer_ack, seg.ack) {
                            entry.last_peer_ack = seg.ack;
                            entry.peer_ack.store(seg.ack, Ordering::Release);
                            entry.dup_ack_count = 0;
                            should_wake = true;
                        }
                    }
                }
                if should_wake
                    && let Ok(mut w) = entry.write_waker.lock()
                    && let Some(waker) = w.take()
                {
                    waker.wake();
                }
                if let Some(pkt) = retransmit_pkt {
                    let _ = self.egress_tx.try_send(pkt);
                }
            }

            if !seg.payload.is_empty() {
                let mut expected = entry.client_ack.load(Ordering::Acquire);
                let mut zero_window = false;
                if seg.seq == expected {
                    if let Some(tx) = entry.to_app_tx.as_ref() {
                        match tx.try_send(Bytes::copy_from_slice(seg.payload)) {
                            Ok(()) => {
                                expected = expected.wrapping_add(seg.payload.len() as u32);
                                while let Some((&ooo_seq, _)) = entry
                                    .ooo_segments
                                    .iter()
                                    .find(|&(&s, _)| seq_le(s, expected))
                                {
                                    let Some(mut next_chunk) = entry.ooo_segments.remove(&ooo_seq)
                                    else {
                                        break;
                                    };
                                    let overlap = expected.wrapping_sub(ooo_seq) as usize;
                                    if overlap >= next_chunk.len() {
                                        continue;
                                    }
                                    if overlap > 0 {
                                        next_chunk = next_chunk.slice(overlap..);
                                    }
                                    let chunk_len = next_chunk.len() as u32;
                                    let send_res =
                                        entry.to_app_tx.as_ref().map(|t| t.try_send(next_chunk));
                                    match send_res {
                                        Some(Ok(())) => {
                                            expected = expected.wrapping_add(chunk_len);
                                        }
                                        Some(Err(mpsc::error::TrySendError::Full(returned))) => {
                                            entry.ooo_segments.insert(expected, returned);
                                            zero_window = true;
                                            break;
                                        }
                                        Some(Err(mpsc::error::TrySendError::Closed(_))) | None => {
                                            break;
                                        }
                                    }
                                }
                                entry.client_ack.store(expected, Ordering::Release);
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                zero_window = true;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    }
                } else if seq_lt(expected, seg.seq) {
                    if entry.ooo_segments.len() < MAX_OOO_SEGMENTS {
                        entry
                            .ooo_segments
                            .entry(seg.seq)
                            .or_insert_with(|| Bytes::copy_from_slice(seg.payload));
                    }
                } else {
                    let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                    if seq_lt(expected, seg_end) {
                        let skip = expected.wrapping_sub(seg.seq) as usize;
                        if skip < seg.payload.len() {
                            let tail = &seg.payload[skip..];
                            if let Some(tx) = entry.to_app_tx.as_ref() {
                                match tx.try_send(Bytes::copy_from_slice(tail)) {
                                    Ok(()) => {
                                        expected = expected.wrapping_add(tail.len() as u32);
                                        while let Some(next_chunk) =
                                            entry.ooo_segments.remove(&expected)
                                        {
                                            let chunk_len = next_chunk.len() as u32;
                                            let send_res = entry
                                                .to_app_tx
                                                .as_ref()
                                                .map(|t| t.try_send(next_chunk));
                                            match send_res {
                                                Some(Ok(())) => {
                                                    expected = expected.wrapping_add(chunk_len);
                                                }
                                                Some(Err(mpsc::error::TrySendError::Full(
                                                    returned,
                                                ))) => {
                                                    entry.ooo_segments.insert(expected, returned);
                                                    zero_window = true;
                                                    break;
                                                }
                                                Some(Err(mpsc::error::TrySendError::Closed(_)))
                                                | None => break,
                                            }
                                        }
                                        entry.client_ack.store(expected, Ordering::Release);
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        zero_window = true;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                                }
                            }
                        }
                    }
                }

                let adv_window = if zero_window {
                    entry.advertised_zero_window.store(true, Ordering::Release);
                    0
                } else {
                    let avail = entry
                        .to_app_tx
                        .as_ref()
                        .map_or(0, mpsc::Sender::capacity)
                        .saturating_mul(self.config.tcp_mss);
                    compute_advertised_window(avail, entry.peer_wscale_enabled)
                };
                let sack_blocks: Vec<(u32, u32)> = entry
                    .ooo_segments
                    .iter()
                    .take(3)
                    .map(|(&s, b)| (s, s.wrapping_add(b.len() as u32)))
                    .collect();
                let ack_pkt = if sack_blocks.is_empty() {
                    build_tcp_packet(
                        key.dst,
                        key.src,
                        entry.server_seq.load(Ordering::Acquire),
                        expected,
                        tcp_flags::ACK,
                        adv_window,
                        &[],
                    )?
                } else {
                    let sack_opts = build_tcp_sack_option(&sack_blocks);
                    build_tcp_packet_with_options(
                        key.dst,
                        key.src,
                        entry.server_seq.load(Ordering::Acquire),
                        expected,
                        tcp_flags::ACK,
                        adv_window,
                        &sack_opts,
                        &[],
                    )?
                };
                let _ = self.egress_tx.try_send(ack_pkt.freeze());
            }
            if (seg.flags & tcp_flags::FIN) != 0 {
                let fin_pos = seg.seq.wrapping_add(seg.payload.len() as u32);
                entry.fin_seq = Some(fin_pos);
            }
            if let Some(fin_pos) = entry.fin_seq {
                let expected = entry.client_ack.load(Ordering::Acquire);
                let fin_adv_win = compute_advertised_window(
                    entry
                        .to_app_tx
                        .as_ref()
                        .map_or(0, mpsc::Sender::capacity)
                        .saturating_mul(self.config.tcp_mss),
                    entry.peer_wscale_enabled,
                );
                if entry.fin_acked {
                    if (seg.flags & tcp_flags::FIN) != 0 {
                        let ack_pkt = build_tcp_packet(
                            key.dst,
                            key.src,
                            entry.server_seq.load(Ordering::Acquire),
                            expected,
                            tcp_flags::ACK,
                            fin_adv_win,
                            &[],
                        )?;
                        let _ = self.egress_tx.try_send(ack_pkt.freeze());
                    }
                } else if expected == fin_pos {
                    let next_ack = expected.wrapping_add(1);
                    entry.client_ack.store(next_ack, Ordering::Release);
                    entry.to_app_tx = None;
                    entry.fin_acked = true;
                    let ack_pkt = build_tcp_packet(
                        key.dst,
                        key.src,
                        entry.server_seq.load(Ordering::Acquire),
                        next_ack,
                        tcp_flags::ACK,
                        fin_adv_win,
                        &[],
                    )?;
                    let _ = self.egress_tx.try_send(ack_pkt.freeze());
                }
            }
        }
        Ok(())
    }

    fn handle_udp(&self, dgram: UdpPacketView<'_>) -> Result<()> {
        if is_non_routable_tun_dest(dgram.dst.ip(), self.config.broadcast_v4) {
            return Ok(());
        }
        let key = FlowKey {
            src: dgram.src,
            dst: dgram.dst,
        };
        let now = Instant::now();

        if let Some(mut existing) = self.udp_flows.get_mut(&key) {
            existing.last_active = now;
            let _ = existing
                .to_app_tx
                .try_send(Bytes::copy_from_slice(dgram.payload));
            return Ok(());
        }

        if self.udp_flows.len() >= self.config.max_udp_flows {
            self.prune_stale_flows(now);
            if self.udp_flows.len() >= self.config.max_udp_flows {
                return Err(ZurvanError::LimitExceeded(
                    "TUN UDP flow table capacity reached".into(),
                ));
            }
        }

        let (to_app_tx, to_app_rx) = mpsc::channel(128);
        let _ = to_app_tx.try_send(Bytes::copy_from_slice(dgram.payload));
        self.udp_flows.insert(
            key,
            UdpFlowState {
                to_app_tx,
                last_active: now,
            },
        );
        let session = TunUdpSession {
            key,
            rx: to_app_rx,
            egress_tx: self.egress_tx.clone(),
            flows: Arc::clone(&self.udp_flows),
        };
        let _ = self.new_udp_tx.try_send(session);
        Ok(())
    }

    pub fn retransmit_expired(&self, now: Instant, rto: Duration) -> usize {
        let mut count = 0_usize;
        let mut dead_flows: Vec<(FlowKey, u32, u32)> = Vec::new();
        for entry in self.tcp_flows.iter() {
            let mut retransmitted = false;
            let mut expired_dead = false;
            if let Ok(mut q) = entry.unacked.lock()
                && let Some(oldest) = q.front_mut()
            {
                let backoff = rto_for_retry(rto, oldest.retries);
                if now.saturating_duration_since(oldest.sent_at) >= backoff {
                    if oldest.retries >= MAX_TCP_RETRIES {
                        expired_dead = true;
                    } else {
                        oldest.retries = oldest.retries.saturating_add(1);
                        oldest.sent_at = now;
                        let _ = self.egress_tx.try_send(oldest.packet.clone());
                        count += 1;
                        retransmitted = true;
                    }
                }
            }
            if expired_dead {
                dead_flows.push((
                    *entry.key(),
                    entry.server_seq.load(Ordering::Acquire),
                    entry.client_ack.load(Ordering::Acquire),
                ));
                continue;
            }
            if !retransmitted
                && entry.peer_window.load(Ordering::Acquire) == 0
                && entry.write_waker.lock().is_ok_and(|w| w.is_some())
            {
                let key = *entry.key();
                let seq = entry.server_seq.load(Ordering::Acquire).wrapping_sub(1);
                let ack = entry.client_ack.load(Ordering::Acquire);
                let adv_window = compute_advertised_window(
                    entry
                        .to_app_tx
                        .as_ref()
                        .map_or(0, mpsc::Sender::capacity)
                        .saturating_mul(self.config.tcp_mss),
                    entry.peer_wscale_enabled,
                );
                if let Ok(probe) =
                    build_tcp_packet(key.dst, key.src, seq, ack, tcp_flags::ACK, adv_window, &[])
                {
                    let _ = self.egress_tx.try_send(probe.freeze());
                    count += 1;
                }
            }
        }
        for (key, seq, ack) in dead_flows {
            if let Some((_, flow)) = self.tcp_flows.remove(&key) {
                flow.peer_rst.store(true, Ordering::Release);
                if let Ok(mut w) = flow.write_waker.lock()
                    && let Some(waker) = w.take()
                {
                    waker.wake();
                }
                if let Ok(rst) = build_tcp_packet(
                    key.dst,
                    key.src,
                    seq,
                    ack,
                    tcp_flags::RST | tcp_flags::ACK,
                    0,
                    &[],
                ) {
                    let _ = self.egress_tx.try_send(rst.freeze());
                }
            }
        }
        count
    }

    pub fn prune_stale_flows(&self, now: Instant) -> (usize, usize) {
        let _ = self.retransmit_expired(now, DEFAULT_TCP_RTO);
        let tcp_before = self.tcp_flows.len();
        self.tcp_flows.retain(|_, state| {
            let keep =
                now.saturating_duration_since(state.last_active) <= self.config.tcp_idle_timeout;
            if !keep {
                state.peer_rst.store(true, Ordering::Release);
                if let Ok(mut w) = state.write_waker.lock()
                    && let Some(waker) = w.take()
                {
                    waker.wake();
                }
            }
            keep
        });
        let tcp_pruned = tcp_before.saturating_sub(self.tcp_flows.len());

        let udp_before = self.udp_flows.len();
        self.udp_flows.retain(|_, state| {
            now.saturating_duration_since(state.last_active) <= self.config.udp_idle_timeout
        });
        let udp_pruned = udp_before.saturating_sub(self.udp_flows.len());

        (tcp_pruned, udp_pruned)
    }
}
