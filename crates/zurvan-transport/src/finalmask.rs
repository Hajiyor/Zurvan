use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentPackets {
    TlsHello,
    Range { from: u64, to: u64 },
}

impl FragmentPackets {
    pub fn parse(spec: &str) -> Result<Self> {
        let s = spec.trim();
        if s.eq_ignore_ascii_case("tlshello") {
            return Ok(Self::TlsHello);
        }
        if s.is_empty() || s == "0" {
            return Ok(Self::Range { from: 0, to: 0 });
        }
        if let Some((a, b)) = s.split_once('-') {
            let from = a
                .trim()
                .parse::<u64>()
                .map_err(|e| ZurvanError::Other(format!("invalid packets range '{s}': {e}")))?;
            let to = b
                .trim()
                .parse::<u64>()
                .map_err(|e| ZurvanError::Other(format!("invalid packets range '{s}': {e}")))?;
            Ok(Self::Range {
                from: from.min(to),
                to: from.max(to),
            })
        } else {
            let v = s
                .parse::<u64>()
                .map_err(|e| ZurvanError::Other(format!("invalid packets value '{s}': {e}")))?;
            Ok(Self::Range { from: v, to: v })
        }
    }
}

pub fn parse_range_usize(spec: &str) -> Result<(usize, usize)> {
    let s = spec.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo = a
            .trim()
            .parse::<usize>()
            .map_err(|e| ZurvanError::Other(format!("invalid range '{s}': {e}")))?;
        let hi = b
            .trim()
            .parse::<usize>()
            .map_err(|e| ZurvanError::Other(format!("invalid range '{s}': {e}")))?;
        Ok((lo.min(hi), lo.max(hi)))
    } else {
        let v = s
            .parse::<usize>()
            .map_err(|e| ZurvanError::Other(format!("invalid number '{s}': {e}")))?;
        Ok((v, v))
    }
}

pub fn parse_range_u64(spec: &str) -> Result<(u64, u64)> {
    let s = spec.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo = a
            .trim()
            .parse::<u64>()
            .map_err(|e| ZurvanError::Other(format!("invalid range '{s}': {e}")))?;
        let hi = b
            .trim()
            .parse::<u64>()
            .map_err(|e| ZurvanError::Other(format!("invalid range '{s}': {e}")))?;
        Ok((lo.min(hi), lo.max(hi)))
    } else {
        let v = s
            .parse::<u64>()
            .map_err(|e| ZurvanError::Other(format!("invalid number '{s}': {e}")))?;
        Ok((v, v))
    }
}

pub fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(ZurvanError::Other(format!(
            "invalid hex length in borrowBytesHex: '{hex}'"
        )));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk)
            .map_err(|e| ZurvanError::Other(format!("invalid hex '{hex}': {e}")))?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|e| ZurvanError::Other(format!("invalid hex '{hex}': {e}")))?;
        out.push(byte);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFinalmaskFragmentConfig {
    pub packets: FragmentPackets,
    pub lengths: Vec<(usize, usize)>,
    pub delays_ms: Vec<(u64, u64)>,
    pub max_split: (usize, usize),
}

impl TcpFinalmaskFragmentConfig {
    fn length_for_segment(&self, seg_idx: usize) -> (usize, usize) {
        if self.lengths.is_empty() {
            return (16, 64);
        }
        let idx = seg_idx.min(self.lengths.len() - 1);
        let (lo, hi) = self.lengths[idx];
        (lo.max(1), hi.max(lo).max(1))
    }

    fn delay_for_segment(&self, seg_idx: usize) -> (u64, u64) {
        if self.delays_ms.is_empty() {
            return (0, 0);
        }
        let idx = seg_idx.min(self.delays_ms.len() - 1);
        let (lo, hi) = self.delays_ms[idx];
        (lo, hi.max(lo))
    }

    fn merge_tls_hello_segments(&self) -> bool {
        self.delays_ms.len() == 1 && self.delays_ms[0].1 == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpBorrowConfig {
    pub borrow_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMergeConfig {
    pub times: usize,
    pub delay_ms: u64,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpFinalmaskStep {
    Merge(TcpMergeConfig),
    Fragment(TcpFinalmaskFragmentConfig),
    Borrow(TcpBorrowConfig),
    HeaderCustom(HeaderCustomMask),
    Sudoku(SudokuMask),
}

static DEFAULT_TCP_FINALMASK: OnceLock<Mutex<Vec<TcpFinalmaskStep>>> = OnceLock::new();

pub fn set_default_tcp_finalmask(steps: Vec<TcpFinalmaskStep>) {
    let cell = DEFAULT_TCP_FINALMASK.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = cell.lock() {
        *guard = steps;
    }
}

pub fn default_tcp_finalmask() -> Vec<TcpFinalmaskStep> {
    let cell = DEFAULT_TCP_FINALMASK.get_or_init(|| Mutex::new(Vec::new()));
    cell.lock().ok().map(|g| g.clone()).unwrap_or_default()
}

pub fn parse_ff_preset(preset: &str) -> Result<(Option<String>, Vec<TcpFinalmaskStep>)> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "frag" | "frag-a" | "fraga" => Ok((
            None,
            vec![
                TcpFinalmaskStep::Fragment(TcpFinalmaskFragmentConfig {
                    packets: FragmentPackets::TlsHello,
                    lengths: vec![(6, 6), (32, 32), (1, 1)],
                    delays_ms: vec![(0, 0)],
                    max_split: (0, 0),
                }),
                TcpFinalmaskStep::Fragment(TcpFinalmaskFragmentConfig {
                    packets: FragmentPackets::Range { from: 1, to: 1 },
                    lengths: vec![(48, 48), (1, 1)],
                    delays_ms: vec![(1, 1)],
                    max_split: (11, 11),
                }),
            ],
        )),
        "oob" => Ok((
            Some("oob.0,0".to_owned()),
            vec![TcpFinalmaskStep::Fragment(TcpFinalmaskFragmentConfig {
                packets: FragmentPackets::Range { from: 1, to: 1 },
                lengths: vec![(43, 43)],
                delays_ms: vec![(30, 30)],
                max_split: (2, 2),
            })],
        )),
        "ttl" => Ok((
            Some("ttl.1,10".to_owned()),
            vec![TcpFinalmaskStep::Fragment(TcpFinalmaskFragmentConfig {
                packets: FragmentPackets::Range { from: 1, to: 1 },
                lengths: vec![(43, 43)],
                delays_ms: vec![(10, 10)],
                max_split: (2, 2),
            })],
        )),
        "oob-ttl" | "full" => Ok((
            Some("oob.9,8;ttl.1,10".to_owned()),
            vec![TcpFinalmaskStep::Fragment(TcpFinalmaskFragmentConfig {
                packets: FragmentPackets::Range { from: 1, to: 1 },
                lengths: vec![(43, 43)],
                delays_ms: vec![(10, 10)],
                max_split: (2, 2),
            })],
        )),
        other => Err(ZurvanError::Other(format!(
            "unknown --ff preset '{other}' (expected: frag, oob, ttl, oob-ttl)"
        ))),
    }
}

pub fn wrap_tcp_finalmask(mut stream: BoxedStream, steps: &[TcpFinalmaskStep]) -> BoxedStream {
    for step in steps.iter().rev() {
        stream = match step {
            TcpFinalmaskStep::Merge(cfg) => Box::new(MergeStream::new(stream, *cfg)),
            TcpFinalmaskStep::Fragment(cfg) => {
                Box::new(FinalmaskFragmentStream::new(stream, cfg.clone()))
            }
            TcpFinalmaskStep::Borrow(cfg) => Box::new(BorrowStream::new(stream, cfg.clone())),
            TcpFinalmaskStep::HeaderCustom(cfg) => {
                Box::new(HeaderCustomStream::new(stream, cfg.clone()))
            }
            TcpFinalmaskStep::Sudoku(cfg) => Box::new(SudokuStream::new(stream, cfg.clone())),
        };
    }
    stream
}

fn rand_between_usize(lo: usize, hi: usize) -> usize {
    if hi <= lo {
        lo
    } else {
        rand::thread_rng().gen_range(lo..=hi)
    }
}

fn rand_between_u64(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        lo
    } else {
        rand::thread_rng().gen_range(lo..=hi)
    }
}

struct PendingChunk {
    data: Vec<u8>,
    delay_ms: u64,
}

pub struct FinalmaskFragmentStream<S> {
    inner: S,
    config: TcpFinalmaskFragmentConfig,
    count: u64,
    queue: VecDeque<PendingChunk>,
    cur_pos: usize,
    pending_reported: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for FinalmaskFragmentStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinalmaskFragmentStream")
            .field("config", &self.config)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl<S> FinalmaskFragmentStream<S> {
    pub fn new(inner: S, config: TcpFinalmaskFragmentConfig) -> Self {
        Self {
            inner,
            config,
            count: 0,
            queue: VecDeque::new(),
            cur_pos: 0,
            pending_reported: 0,
            sleep: None,
        }
    }

    fn plan_chunks(&self, p: &[u8]) -> Option<VecDeque<PendingChunk>> {
        match self.config.packets {
            FragmentPackets::TlsHello => {
                if self.count != 1 || p.len() <= 5 || p[0] != 22 {
                    return None;
                }
                let record_len = 5 + ((usize::from(p[3]) << 8) | usize::from(p[4]));
                if p.len() < record_len {
                    return None;
                }
                let data = &p[5..record_len];
                let merge_hello = self.config.merge_tls_hello_segments();
                let max_split =
                    rand_between_usize(self.config.max_split.0, self.config.max_split.1);
                let mut chunks = VecDeque::new();
                let mut merged = Vec::new();
                let mut from = 0_usize;
                let mut split_num = 0_usize;

                while from < data.len() {
                    let (lo, hi) = self.config.length_for_segment(split_num);
                    let mut to = from.saturating_add(rand_between_usize(lo, hi));
                    if to > data.len() || (max_split > 0 && split_num + 1 >= max_split) {
                        to = data.len();
                    }
                    let l = to - from;
                    let mut rec = Vec::with_capacity(5 + l);
                    rec.extend_from_slice(&p[..3]);
                    rec.push((l >> 8) as u8);
                    rec.push(l as u8);
                    rec.extend_from_slice(&data[from..to]);
                    from = to;

                    if merge_hello {
                        merged.extend_from_slice(&rec);
                    } else {
                        let (d_lo, d_hi) = self.config.delay_for_segment(split_num);
                        let delay_ms = if d_hi > 0 {
                            rand_between_u64(d_lo, d_hi)
                        } else {
                            0
                        };
                        chunks.push_back(PendingChunk {
                            data: rec,
                            delay_ms,
                        });
                    }
                    split_num += 1;
                }

                if !merged.is_empty() {
                    chunks.push_back(PendingChunk {
                        data: merged,
                        delay_ms: 0,
                    });
                }
                if p.len() > record_len {
                    chunks.push_back(PendingChunk {
                        data: p[record_len..].to_vec(),
                        delay_ms: 0,
                    });
                }
                Some(chunks)
            }
            FragmentPackets::Range { from, to } => {
                if from != 0 && (self.count < from || self.count > to) {
                    return None;
                }
                if p.is_empty() {
                    return None;
                }
                let max_split =
                    rand_between_usize(self.config.max_split.0, self.config.max_split.1);
                let mut chunks = VecDeque::new();
                let mut offset = 0_usize;
                let mut split_num = 0_usize;

                while offset < p.len() {
                    let (lo, hi) = self.config.length_for_segment(split_num);
                    let mut end = offset.saturating_add(rand_between_usize(lo, hi));
                    if end > p.len() || (max_split > 0 && split_num + 1 >= max_split) {
                        end = p.len();
                    }
                    let (d_lo, d_hi) = self.config.delay_for_segment(split_num);
                    let delay_ms = if d_hi > 0 && end < p.len() {
                        rand_between_u64(d_lo, d_hi)
                    } else {
                        0
                    };
                    chunks.push_back(PendingChunk {
                        data: p[offset..end].to_vec(),
                        delay_ms,
                    });
                    offset = end;
                    split_num += 1;
                }
                Some(chunks)
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FinalmaskFragmentStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FinalmaskFragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            if let Some(sleep) = &mut this.sleep {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        this.sleep = None;
                    }
                }
            }

            if let Some(front) = this.queue.front() {
                while this.cur_pos < front.data.len() {
                    match Pin::new(&mut this.inner).poll_write(cx, &front.data[this.cur_pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            this.queue.clear();
                            this.cur_pos = 0;
                            this.pending_reported = 0;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.queue.clear();
                            this.cur_pos = 0;
                            this.pending_reported = 0;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero in finalmask fragment",
                            )));
                        }
                        Poll::Ready(Ok(n)) => this.cur_pos += n,
                    }
                }
                let delay_ms = front.delay_ms;
                this.queue.pop_front();
                this.cur_pos = 0;
                if delay_ms > 0 && !this.queue.is_empty() {
                    this.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                        delay_ms,
                    ))));
                    continue;
                }
                if this.queue.is_empty() {
                    let rep = this.pending_reported;
                    this.pending_reported = 0;
                    return Poll::Ready(Ok(rep));
                }
                continue;
            }

            this.count = this.count.saturating_add(1);
            if let Some(chunks) = this.plan_chunks(buf) {
                this.queue = chunks;
                this.cur_pos = 0;
                this.pending_reported = buf.len();
                continue;
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for FinalmaskFragmentStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        let done = match self.config.packets {
            FragmentPackets::TlsHello => self.count >= 1,
            FragmentPackets::Range { from, to } => from != 0 && self.count > to,
        };
        if done && self.queue.is_empty() && self.sleep.is_none() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub struct BorrowStream<S> {
    inner: S,
    borrow_bytes: Vec<u8>,
    count: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_reported: usize,
}

impl<S> BorrowStream<S> {
    pub fn new(inner: S, cfg: TcpBorrowConfig) -> Self {
        Self {
            inner,
            borrow_bytes: cfg.borrow_bytes,
            count: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_reported: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BorrowStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BorrowStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.pending_buf.is_empty() {
            while this.pending_pos < this.pending_buf.len() {
                match Pin::new(&mut this.inner)
                    .poll_write(cx, &this.pending_buf[this.pending_pos..])
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero in borrow finalmask",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.pending_pos += n,
                }
            }
            this.pending_buf.clear();
            this.pending_pos = 0;
            let rep = this.pending_reported;
            this.pending_reported = 0;
            return Poll::Ready(Ok(rep));
        }

        if this.borrow_bytes.is_empty() || this.count >= 2 {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        this.count += 1;
        match this.count {
            1 => {
                this.pending_buf.clear();
                this.pending_buf
                    .reserve(buf.len() + this.borrow_bytes.len());
                this.pending_buf.extend_from_slice(buf);
                this.pending_buf.extend_from_slice(&this.borrow_bytes);
                this.pending_pos = 0;
                this.pending_reported = buf.len();
                self.poll_write(cx, buf)
            }
            2 => {
                let bb = &this.borrow_bytes;
                if buf.len() < bb.len() || &buf[..bb.len()] != bb.as_slice() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "borrow finalmask: second packet does not start with borrow bytes",
                    )));
                }
                let rest = &buf[bb.len()..];
                if rest.is_empty() {
                    return Poll::Ready(Ok(buf.len()));
                }
                this.pending_buf.clear();
                this.pending_buf.extend_from_slice(rest);
                this.pending_pos = 0;
                this.pending_reported = buf.len();
                self.poll_write(cx, buf)
            }
            _ => Pin::new(&mut this.inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for BorrowStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.count >= 2 && self.pending_buf.is_empty() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

pub struct MergeStream<S> {
    inner: S,
    delay: Duration,
    max_bytes: usize,
    unlimited: bool,
    remaining: usize,
    buf: Vec<u8>,
    flushing: Vec<u8>,
    flushing_pos: usize,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for MergeStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeStream")
            .field("delay", &self.delay)
            .field("max_bytes", &self.max_bytes)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<S> MergeStream<S> {
    pub fn new(inner: S, cfg: TcpMergeConfig) -> Self {
        Self {
            inner,
            delay: Duration::from_millis(cfg.delay_ms.max(1)),
            max_bytes: cfg.max_bytes.max(1),
            unlimited: cfg.times == 0,
            remaining: cfg.times,
            buf: Vec::new(),
            flushing: Vec::new(),
            flushing_pos: 0,
            timer: None,
        }
    }

    fn poll_drain_flushing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.flushing_pos < self.flushing.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.flushing[self.flushing_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero in merge finalmask",
                    )));
                }
                Poll::Ready(Ok(n)) => self.flushing_pos += n,
            }
        }
        self.flushing.clear();
        self.flushing_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn begin_flush(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        self.timer = None;
        self.flushing = std::mem::take(&mut self.buf);
        self.flushing_pos = 0;
        if !self.unlimited && self.remaining > 0 {
            self.remaining -= 1;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MergeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.flushing.is_empty()
            && let Poll::Ready(Err(err)) = this.poll_drain_flushing(cx)
        {
            return Poll::Ready(Err(err));
        }
        if let Some(timer) = &mut this.timer
            && let Poll::Ready(()) = timer.as_mut().poll(cx)
        {
            this.begin_flush();
            if let Poll::Ready(Err(err)) = this.poll_drain_flushing(cx) {
                return Poll::Ready(Err(err));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MergeStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.flushing.is_empty() {
            match this.poll_drain_flushing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if !this.unlimited && this.remaining == 0 {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if this.buf.len().saturating_add(buf.len()) >= this.max_bytes {
            if !this.buf.is_empty() {
                this.begin_flush();
                match this.poll_drain_flushing(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        this.buf.extend_from_slice(buf);
        if this.timer.is_none() {
            let mut timer = Box::pin(tokio::time::sleep(this.delay));
            let _ = timer.as_mut().poll(cx);
            this.timer = Some(timer);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.buf.is_empty() && this.flushing.is_empty() {
            this.begin_flush();
        }
        if !this.flushing.is_empty() {
            match this.poll_drain_flushing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.buf.is_empty() && this.flushing.is_empty() {
            this.begin_flush();
        }
        if !this.flushing.is_empty() {
            match this.poll_drain_flushing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for MergeStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if !self.unlimited && self.remaining == 0 && self.buf.is_empty() && self.flushing.is_empty()
        {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderCustomMask {
    pub client_prefix: Vec<u8>,
    pub server_prefix: Vec<u8>,
}

impl HeaderCustomMask {
    pub fn wrap_outbound(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.client_prefix.len() + payload.len());
        out.extend_from_slice(&self.client_prefix);
        out.extend_from_slice(payload);
        out
    }

    pub fn unwrap_inbound<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        data.strip_prefix(self.server_prefix.as_slice())
    }
}

pub struct HeaderCustomStream<S> {
    inner: S,
    mask: HeaderCustomMask,
    prefix_written: usize,
    stripped_prefix: bool,
    prefix_acc: Vec<u8>,
    read_pending: Vec<u8>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for HeaderCustomStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderCustomStream").finish_non_exhaustive()
    }
}

impl<S> HeaderCustomStream<S> {
    pub const fn new(inner: S, mask: HeaderCustomMask) -> Self {
        Self {
            inner,
            mask,
            prefix_written: 0,
            stripped_prefix: false,
            prefix_acc: Vec::new(),
            read_pending: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HeaderCustomStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.read_pending.is_empty() {
            let take = this.read_pending.len().min(buf.remaining());
            let drained: Vec<u8> = this.read_pending.drain(..take).collect();
            buf.put_slice(&drained);
            return Poll::Ready(Ok(()));
        }
        if this.stripped_prefix || this.mask.server_prefix.is_empty() {
            this.stripped_prefix = true;
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let need = this.mask.server_prefix.len();
        while this.prefix_acc.len() < need {
            let mut tmp = vec![0_u8; need - this.prefix_acc.len()];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if this.prefix_acc.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before full header-custom server prefix",
                        )));
                    }
                    this.prefix_acc.extend_from_slice(filled);
                }
            }
        }
        let Some(rest) = this.mask.unwrap_inbound(&this.prefix_acc) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header-custom server prefix mismatch",
            )));
        };
        let rest_owned = rest.to_vec();
        this.prefix_acc.clear();
        this.stripped_prefix = true;
        if !rest_owned.is_empty() {
            let take = rest_owned.len().min(buf.remaining());
            buf.put_slice(&rest_owned[..take]);
            if take < rest_owned.len() {
                this.read_pending.extend_from_slice(&rest_owned[take..]);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderCustomStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.prefix_written < this.mask.client_prefix.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.mask.client_prefix[this.prefix_written..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero sending header-custom prefix",
                    )));
                }
                Poll::Ready(Ok(n)) => this.prefix_written += n,
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for HeaderCustomStream<S> {}

pub struct SudokuStream<S> {
    inner: S,
    mask: SudokuMask,
    write_pos: usize,
    read_pos: usize,
    write_pending: Vec<u8>,
    write_pending_pos: usize,
    write_plain_pending: usize,
    read_raw_pending: Vec<u8>,
    read_plain_pending: Vec<u8>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for SudokuStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SudokuStream").finish_non_exhaustive()
    }
}

impl<S> SudokuStream<S> {
    pub const fn new(inner: S, mask: SudokuMask) -> Self {
        Self {
            inner,
            mask,
            write_pos: 0,
            read_pos: 0,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            write_plain_pending: 0,
            read_raw_pending: Vec::new(),
            read_plain_pending: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SudokuStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_plain_pending.is_empty() {
                let take = this.read_plain_pending.len().min(buf.remaining());
                let drained: Vec<u8> = this.read_plain_pending.drain(..take).collect();
                buf.put_slice(&drained);
                return Poll::Ready(Ok(()));
            }
            let max_raw = if this.mask.ascii_bias {
                (buf.remaining().max(1) * 2).min(16 * 1024)
            } else {
                buf.remaining().clamp(1, 16 * 1024)
            };
            let mut tmp = vec![0_u8; max_raw];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if this.read_raw_pending.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated sudoku ASCII pair at EOF",
                        )));
                    }
                    this.read_raw_pending.extend_from_slice(filled);
                    let dec_len = if this.mask.ascii_bias {
                        this.read_raw_pending.len() & !1
                    } else {
                        this.read_raw_pending.len()
                    };
                    if dec_len == 0 {
                        continue;
                    }
                    let chunk: Vec<u8> = this.read_raw_pending.drain(..dec_len).collect();
                    let decoded = match this.mask.decode_at(&chunk, this.read_pos) {
                        Ok(d) => d,
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    this.read_pos = this.read_pos.wrapping_add(decoded.len());
                    this.read_plain_pending.extend_from_slice(&decoded);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SudokuStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_pending.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(16 * 1024);
            this.write_pending = this.mask.encode_at(&buf[..take], this.write_pos);
            this.write_pending_pos = 0;
            this.write_plain_pending = take;
        }
        while this.write_pending_pos < this.write_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_pending[this.write_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero in sudoku finalmask",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pending_pos += n,
            }
        }
        this.write_pending.clear();
        this.write_pending_pos = 0;
        let written = this.write_plain_pending;
        this.write_plain_pending = 0;
        this.write_pos = this.write_pos.wrapping_add(written);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pending_pos < this.write_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_pending[this.write_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing sudoku finalmask",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pending_pos += n,
            }
        }
        if this.write_plain_pending > 0 {
            this.write_pos = this.write_pos.wrapping_add(this.write_plain_pending);
            this.write_plain_pending = 0;
        }
        this.write_pending.clear();
        this.write_pending_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for SudokuStream<S> {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudokuMask {
    pub key: [u8; 32],
    pub ascii_bias: bool,
}

impl SudokuMask {
    pub fn new(password: &str, ascii_bias: bool) -> Self {
        let hash = blake3::hash(password.as_bytes());
        Self {
            key: *hash.as_bytes(),
            ascii_bias,
        }
    }

    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        self.encode_at(data, 0)
    }

    fn encode_at(&self, data: &[u8], offset: usize) -> Vec<u8> {
        let cap = if self.ascii_bias {
            data.len() * 2
        } else {
            data.len()
        };
        let mut out = Vec::with_capacity(cap);
        for (i, &b) in data.iter().enumerate() {
            let k = self.key[offset.wrapping_add(i) % 32];
            let x = b ^ k;
            if self.ascii_bias {
                out.push(0x41 + (x >> 4));
                out.push(0x61 + (x & 0x0f));
            } else {
                out.push(x);
            }
        }
        out
    }

    pub fn decode(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.decode_at(data, 0)
    }

    fn decode_at(&self, data: &[u8], offset: usize) -> Result<Vec<u8>> {
        if self.ascii_bias {
            if !data.len().is_multiple_of(2) {
                return Err(ZurvanError::Protocol(
                    "sudoku masked payload odd length".into(),
                ));
            }
            let mut out = Vec::with_capacity(data.len() / 2);
            for (i, pair) in data.as_chunks::<2>().0.iter().enumerate() {
                if !(0x41..=0x50).contains(&pair[0]) || !(0x61..=0x70).contains(&pair[1]) {
                    return Err(ZurvanError::Protocol("invalid sudoku ASCII nibble".into()));
                }
                let x = ((pair[0] - 0x41) << 4) | (pair[1] - 0x61);
                out.push(x ^ self.key[offset.wrapping_add(i) % 32]);
            }
            Ok(out)
        } else {
            Ok(data
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ self.key[offset.wrapping_add(i) % 32])
                .collect())
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicFinalmaskParams {
    pub congestion: Option<String>,
    pub brutal_up_mbps: Option<u64>,
    pub brutal_down_mbps: Option<u64>,
    pub udp_hop_ports: Option<String>,
    pub udp_hop_interval_secs: Option<u64>,
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn tlshello_fragment_with_zero_delay_repacks_into_valid_tls_records() {
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let cfg = TcpFinalmaskFragmentConfig {
            packets: FragmentPackets::TlsHello,
            lengths: vec![(6, 6), (4, 4), (100, 100)],
            delays_ms: vec![(0, 0)],
            max_split: (0, 0),
        };

        let mut tls_hello = vec![22_u8, 3, 1, 0, 16];
        tls_hello.extend_from_slice(b"0123456789abcdef");

        let mut cli = FinalmaskFragmentStream::new(c_io, cfg);
        cli.write_all(&tls_hello).await.unwrap();

        let mut wire = vec![0_u8; 256];
        let n = s_io.read(&mut wire).await.unwrap();
        let got = &wire[..n];
        assert_eq!(got.len(), (5 + 6) + (5 + 4) + (5 + 6));
        assert_eq!(&got[..5], &[22, 3, 1, 0, 6]);
        assert_eq!(&got[5..11], b"012345");
        assert_eq!(&got[11..16], &[22, 3, 1, 0, 4]);
        assert_eq!(&got[16..20], b"6789");
        assert_eq!(&got[20..25], &[22, 3, 1, 0, 6]);
        assert_eq!(&got[25..31], b"abcdef");
    }

    #[tokio::test]
    async fn borrow_mask_appends_to_first_and_strips_from_second() {
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let cfg = TcpBorrowConfig {
            borrow_bytes: parse_hex_bytes("deadbeef").unwrap(),
        };
        let mut cli = BorrowStream::new(c_io, cfg);
        cli.write_all(b"part1").await.unwrap();
        cli.write_all(b"\xde\xad\xbe\xefpart2").await.unwrap();
        cli.write_all(b"part3").await.unwrap();
        cli.shutdown().await.unwrap();

        let mut out = Vec::new();
        s_io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"part1\xde\xad\xbe\xefpart2part3");
    }
}
