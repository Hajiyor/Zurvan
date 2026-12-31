use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};

const KCP_CMD_PUSH: u8 = 81;
const KCP_CMD_ACK: u8 = 82;
const KCP_OVERHEAD: usize = 24;

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() < 0
}

#[inline]
const fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() >= 0
}

#[derive(Debug, Clone, Copy)]
pub struct KcpConfig {
    pub conv: u32,
    pub mtu: usize,
    pub snd_wnd: usize,
    pub rcv_wnd: usize,
    pub interval: Duration,
    pub rto_min: Duration,
    pub fast_resend: u32,
    pub max_queue_packets: usize,
}

impl Default for KcpConfig {
    fn default() -> Self {
        Self {
            conv: 1,
            mtu: 200,
            snd_wnd: 128,
            rcv_wnd: 128,
            interval: Duration::from_millis(20),
            rto_min: Duration::from_millis(150),
            fast_resend: 2,
            max_queue_packets: 2048,
        }
    }
}

#[derive(Debug, Clone)]
struct KcpSegment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    data: Bytes,
    resend_at: Instant,
    rto: Duration,
    fastack: u32,
    xmit: u32,
}

impl KcpSegment {
    fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.conv);
        out.put_u8(self.cmd);
        out.put_u8(self.frg);
        out.put_u16_le(self.wnd);
        out.put_u32_le(self.ts);
        out.put_u32_le(self.sn);
        out.put_u32_le(self.una);
        out.put_u32_le(self.data.len() as u32);
        out.extend_from_slice(&self.data);
    }

    fn decode_all(mut raw: &[u8]) -> Vec<Self> {
        let mut segs = Vec::new();
        while raw.len() >= KCP_OVERHEAD {
            let conv = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let cmd = raw[4];
            let frg = raw[5];
            let wnd = u16::from_le_bytes([raw[6], raw[7]]);
            let ts = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let sn = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            let una = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
            let len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
            if raw.len() < KCP_OVERHEAD + len {
                break;
            }
            let data = Bytes::copy_from_slice(&raw[KCP_OVERHEAD..KCP_OVERHEAD + len]);
            raw = &raw[KCP_OVERHEAD + len..];
            segs.push(Self {
                conv,
                cmd,
                frg,
                wnd,
                ts,
                sn,
                una,
                data,
                resend_at: Instant::now(),
                rto: Duration::from_millis(100),
                fastack: 0,
                xmit: 0,
            });
        }
        segs
    }
}

struct KcpCore {
    cfg: KcpConfig,
    epoch: Instant,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    rto: Duration,
    snd_queue: VecDeque<Bytes>,
    snd_buf: BTreeMap<u32, KcpSegment>,
    rcv_buf: BTreeMap<u32, Bytes>,
    ack_list: Vec<(u32, u32)>,
}

impl KcpCore {
    fn new(cfg: KcpConfig) -> Self {
        Self {
            cfg,
            epoch: Instant::now(),
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            rto: cfg.rto_min.max(Duration::from_millis(250)),
            snd_queue: VecDeque::new(),
            snd_buf: BTreeMap::new(),
            rcv_buf: BTreeMap::new(),
            ack_list: Vec::new(),
        }
    }

    fn now_ms(&self) -> u32 {
        self.epoch.elapsed().as_millis() as u32
    }

    fn mss(&self) -> usize {
        self.cfg.mtu.saturating_sub(KCP_OVERHEAD).max(16)
    }

    fn can_enqueue(&self) -> bool {
        self.snd_queue.len() < self.cfg.max_queue_packets.max(1)
    }

    fn enqueue_send(&mut self, data: &[u8]) -> Result<(), io::Error> {
        let mss = self.mss();
        let chunks = data.len().div_ceil(mss);
        let max_hard = self.cfg.max_queue_packets.max(1).saturating_mul(2);
        if self.snd_queue.len().saturating_add(chunks) > max_hard {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "KCP send queue full",
            ));
        }
        for chunk in data.chunks(mss) {
            self.snd_queue.push_back(Bytes::copy_from_slice(chunk));
        }
        Ok(())
    }

    fn input(&mut self, packet: &[u8]) -> Vec<Bytes> {
        let mut delivered = Vec::new();
        let now_ms = self.now_ms();
        for seg in KcpSegment::decode_all(packet) {
            if seg.conv != self.cfg.conv {
                continue;
            }
            self.parse_una(seg.una);
            match seg.cmd {
                KCP_CMD_ACK => {
                    if seq_ge(now_ms, seg.ts) {
                        let rtt = Duration::from_millis(u64::from(now_ms.wrapping_sub(seg.ts)));
                        self.rto = (rtt * 2).clamp(self.cfg.rto_min, Duration::from_secs(2));
                    }
                    self.snd_buf.remove(&seg.sn);
                    for (sn, s) in &mut self.snd_buf {
                        if seq_lt(*sn, seg.sn) {
                            s.fastack = s.fastack.saturating_add(1);
                        }
                    }
                    self.update_una();
                }
                KCP_CMD_PUSH => {
                    self.ack_list.push((seg.sn, seg.ts));
                    if seq_ge(seg.sn, self.rcv_nxt)
                        && seq_lt(seg.sn, self.rcv_nxt.wrapping_add(self.cfg.rcv_wnd as u32))
                    {
                        self.rcv_buf.entry(seg.sn).or_insert(seg.data);
                    }
                    while let Some(chunk) = self.rcv_buf.remove(&self.rcv_nxt) {
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                        if !chunk.is_empty() {
                            delivered.push(chunk);
                        }
                    }
                }
                _ => {}
            }
        }
        delivered
    }

    fn parse_una(&mut self, una: u32) {
        self.snd_buf.retain(|sn, _| seq_ge(*sn, una));
        self.update_una();
    }

    fn update_una(&mut self) {
        self.snd_una = self.snd_buf.keys().next().copied().unwrap_or(self.snd_nxt);
    }

    fn flush(&mut self) -> Vec<Bytes> {
        let now = Instant::now();
        let now_ms = self.now_ms();
        let mut out_packets = Vec::new();

        while self.snd_buf.len() < self.cfg.snd_wnd {
            let Some(data) = self.snd_queue.pop_front() else {
                break;
            };
            let sn = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            let seg = KcpSegment {
                conv: self.cfg.conv,
                cmd: KCP_CMD_PUSH,
                frg: 0,
                wnd: self.cfg.rcv_wnd as u16,
                ts: now_ms,
                sn,
                una: self.rcv_nxt,
                data,
                resend_at: now,
                rto: self.rto,
                fastack: 0,
                xmit: 0,
            };
            self.snd_buf.insert(sn, seg);
        }

        let mtu = self.cfg.mtu.max(KCP_OVERHEAD + 16);
        let mut pkt = BytesMut::with_capacity(mtu);

        for (sn, ts) in self.ack_list.drain(..) {
            if pkt.len() + KCP_OVERHEAD > mtu && !pkt.is_empty() {
                out_packets.push(pkt.split().freeze());
            }
            let ack = KcpSegment {
                conv: self.cfg.conv,
                cmd: KCP_CMD_ACK,
                frg: 0,
                wnd: self.cfg.rcv_wnd as u16,
                ts,
                sn,
                una: self.rcv_nxt,
                data: Bytes::new(),
                resend_at: now,
                rto: self.rto,
                fastack: 0,
                xmit: 0,
            };
            ack.encode(&mut pkt);
        }

        for seg in self.snd_buf.values_mut() {
            let need_send = seg.xmit == 0
                || now >= seg.resend_at
                || (self.cfg.fast_resend > 0 && seg.fastack >= self.cfg.fast_resend);
            if need_send {
                seg.ts = now_ms;
                seg.una = self.rcv_nxt;
                seg.xmit = seg.xmit.saturating_add(1);
                if seg.xmit == 1 {
                    seg.rto = self.rto;
                } else {
                    seg.rto = (seg.rto * 3 / 2).min(Duration::from_secs(2));
                }
                seg.resend_at = now + seg.rto;
                seg.fastack = 0;

                let needed = KCP_OVERHEAD + seg.data.len();
                if pkt.len() + needed > mtu && !pkt.is_empty() {
                    out_packets.push(pkt.split().freeze());
                }
                seg.encode(&mut pkt);
            }
        }

        if !pkt.is_empty() {
            out_packets.push(pkt.freeze());
        }
        out_packets
    }
}

pub struct KcpStream {
    app_rx: mpsc::Receiver<Bytes>,
    app_tx: PollSender<Bytes>,
    read_buf: BytesMut,
    cancel: CancellationToken,
}

impl std::fmt::Debug for KcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KcpStream").finish()
    }
}

impl KcpStream {
    pub fn spawn(
        cfg: KcpConfig,
        pkt_tx: mpsc::Sender<Bytes>,
        mut pkt_rx: mpsc::Receiver<Bytes>,
        parent_cancel: &CancellationToken,
    ) -> Self {
        let cancel = parent_cancel.child_token();
        let (app_out_tx, mut app_out_rx) = mpsc::channel::<Bytes>(cfg.max_queue_packets);
        let (app_in_tx, app_in_rx) = mpsc::channel::<Bytes>(cfg.max_queue_packets);

        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut kcp = KcpCore::new(cfg);
            let mut ticker = tokio::time::interval(cfg.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => break,
                    maybe_app = app_out_rx.recv(), if kcp.can_enqueue() => {
                        if let Some(data) = maybe_app {
                            if let Err(err) = kcp.enqueue_send(&data) {
                                tracing::warn!(error = %err, "kcp enqueue_send overflow");
                            }
                            for pkt in kcp.flush() {
                                if pkt_tx.send(pkt).await.is_err() {
                                    task_cancel.cancel();
                                    break;
                                }
                            }
                        } else {
                            for pkt in kcp.flush() {
                                let _ = pkt_tx.send(pkt).await;
                            }
                            break;
                        }
                    }
                    maybe_pkt = pkt_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        let delivered = kcp.input(&pkt);
                        for chunk in delivered {
                            if app_in_tx.send(chunk).await.is_err() {
                                task_cancel.cancel();
                                break;
                            }
                        }
                        for out in kcp.flush() {
                            if pkt_tx.send(out).await.is_err() {
                                task_cancel.cancel();
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        for out in kcp.flush() {
                            if pkt_tx.send(out).await.is_err() {
                                task_cancel.cancel();
                                break;
                            }
                        }
                    }
                }
            }
        });

        Self {
            app_rx: app_in_rx,
            app_tx: PollSender::new(app_out_tx),
            read_buf: BytesMut::new(),
            cancel,
        }
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.app_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        match this.app_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kcp stream closed",
            ))),
            Poll::Ready(Ok(())) => {
                let slice = &buf[..buf.len().min(16 * 1024)];
                match this.app_tx.send_item(Bytes::copy_from_slice(slice)) {
                    Ok(()) => Poll::Ready(Ok(slice.len())),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "kcp stream closed",
                    ))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.cancel.cancel();
        Poll::Ready(Ok(()))
    }
}

impl zurvan_common::ProxyStream for KcpStream {}

#[cfg(test)]
mod tests {
    use rand::{Rng as _, SeedableRng as _};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn kcp_recovers_from_loss_and_reordering() {
        let cancel = CancellationToken::new();
        let (c_tx, mut c_wire_rx) = mpsc::channel::<Bytes>(256);
        let (s_wire_tx, s_rx) = mpsc::channel::<Bytes>(256);
        let (s_tx, mut s_wire_rx) = mpsc::channel::<Bytes>(256);
        let (c_wire_tx, c_rx) = mpsc::channel::<Bytes>(256);

        let bridge_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut rng = rand::rngs::StdRng::from_seed([42_u8; 32]);
            let mut drop_counter = 0_u32;
            loop {
                tokio::select! {
                    () = bridge_cancel.cancelled() => break,
                    Some(pkt) = c_wire_rx.recv() => {
                        drop_counter += 1;
                        if !drop_counter.is_multiple_of(5) || rng.gen_bool(0.2) {
                            let _ = s_wire_tx.send(pkt).await;
                        }
                    }
                    Some(pkt) = s_wire_rx.recv() => {
                        let _ = c_wire_tx.send(pkt).await;
                    }
                }
            }
        });

        let cfg = KcpConfig {
            interval: Duration::from_millis(5),
            rto_min: Duration::from_millis(15),
            ..KcpConfig::default()
        };
        let mut client = KcpStream::spawn(cfg, c_tx, c_rx, &cancel);
        let mut server = KcpStream::spawn(cfg, s_tx, s_rx, &cancel);

        let payload: Vec<u8> = (0..4096_usize).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client
        });

        let mut got = vec![0_u8; 4096];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        let _client = writer.await.unwrap();
        cancel.cancel();
    }
}
