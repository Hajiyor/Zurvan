use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{Result, ZurvanError};
use crate::pool::{PooledBuf, SizeClass};
use crate::session::TrafficCounters;
use crate::traits::{BoxFuture, ProxyStream};

#[derive(Debug, Clone, Copy)]
pub struct RelayConfig {
    pub initial_class: SizeClass,

    pub max_class: SizeClass,

    pub scale_up_streak: u8,

    pub idle_shrink_after: Duration,

    pub idle_timeout: Duration,

    pub half_close_timeout: Duration,

    pub allow_fast_path: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            initial_class: SizeClass::Small,
            max_class: SizeClass::XLarge,
            scale_up_streak: 1,
            idle_shrink_after: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
            half_close_timeout: Duration::from_secs(15),
            allow_fast_path: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    pub a_to_b: u64,
    pub b_to_a: u64,
    pub used_fast_path: bool,
}

pub trait FastPathHook: Send + Sync {
    fn supports_fast_path(&self) -> bool {
        true
    }

    fn try_relay<'a, A, B>(
        &'a self,
        a: &'a mut A,
        b: &'a mut B,
        counters: &'a TrafficCounters,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
    where
        A: ProxyStream,
        B: ProxyStream;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopFastPath;

impl FastPathHook for NoopFastPath {
    fn supports_fast_path(&self) -> bool {
        false
    }

    fn try_relay<'a, A, B>(
        &'a self,
        _a: &'a mut A,
        _b: &'a mut B,
        _counters: &'a TrafficCounters,
        _cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
    where
        A: ProxyStream,
        B: ProxyStream,
    {
        Box::pin(async { Ok(None) })
    }
}

pub async fn copy_bidirectional_pooled<A, B>(
    a: &mut A,
    b: &mut B,
    counters: &TrafficCounters,
    cancel: &CancellationToken,
    config: RelayConfig,
) -> Result<RelayStats>
where
    A: ProxyStream,
    B: ProxyStream,
{
    copy_bidirectional_with_hook(a, b, counters, cancel, config, &NoopFastPath).await
}

const MAX_POLL_ITERS: usize = 16;

#[allow(clippy::too_many_lines)]
pub async fn copy_bidirectional_with_hook<A, B, H>(
    a: &mut A,
    b: &mut B,
    counters: &TrafficCounters,
    cancel: &CancellationToken,
    config: RelayConfig,
    fast_path: &H,
) -> Result<RelayStats>
where
    A: ProxyStream,
    B: ProxyStream,
    H: FastPathHook,
{
    if cancel.is_cancelled() {
        return Err(ZurvanError::Cancelled);
    }

    let mut try_fast_path = config.allow_fast_path && fast_path.supports_fast_path();
    if try_fast_path
        && a.is_splice_eligible()
        && b.is_splice_eligible()
        && let Some((a_to_b, b_to_a)) = fast_path.try_relay(a, b, counters, cancel).await?
    {
        return Ok(RelayStats {
            a_to_b,
            b_to_a,
            used_fast_path: true,
        });
    }

    let now = Instant::now();
    let mut a_to_b = HalfRelay::new(config, now);
    let mut b_to_a = HalfRelay::new(config, now);

    let idle_sleep = tokio::time::sleep_until(now + config.idle_timeout);
    tokio::pin!(idle_sleep);
    let mut active_since_arm = false;
    let half_close_sleep = tokio::time::sleep_until(now + config.idle_timeout);
    tokio::pin!(half_close_sleep);
    let mut half_close_armed = false;

    let cancel_fut = cancel.cancelled();
    tokio::pin!(cancel_fut);

    loop {
        let mut handoff_to_fast_path = false;
        let phase_stats = {
            let mut relay_fut = std::future::poll_fn(|cx| {
                if cancel_fut.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(ZurvanError::Cancelled));
                }

                let mut made_progress = false;
                let mut iters = 0_usize;

                loop {
                    if iters >= MAX_POLL_ITERS {
                        cx.waker().wake_by_ref();
                        break;
                    }
                    iters += 1;
                    let mut iter_ready = false;

                    match a_to_b.poll_transfer(cx, a, b, counters, true, try_fast_path) {
                        Poll::Ready(Ok(progressed)) => {
                            made_progress |= progressed;
                            if progressed && !a_to_b.is_done() {
                                iter_ready = true;
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            made_progress |= a_to_b.take_progress_flag();
                        }
                    }

                    match b_to_a.poll_transfer(cx, b, a, counters, false, try_fast_path) {
                        Poll::Ready(Ok(progressed)) => {
                            made_progress |= progressed;
                            if progressed && !b_to_a.is_done() {
                                iter_ready = true;
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            made_progress |= b_to_a.take_progress_flag();
                        }
                    }

                    if a_to_b.is_done() && b_to_a.is_done() {
                        return Poll::Ready(Ok(RelayStats {
                            a_to_b: a_to_b.total_bytes,
                            b_to_a: b_to_a.total_bytes,
                            used_fast_path: false,
                        }));
                    }

                    if try_fast_path
                        && matches!(a_to_b.state, HalfState::Active)
                        && matches!(b_to_a.state, HalfState::Active)
                        && a_to_b.pos == a_to_b.cap
                        && b_to_a.pos == b_to_a.cap
                        && a.is_splice_eligible()
                        && b.is_splice_eligible()
                    {
                        handoff_to_fast_path = true;
                        return Poll::Ready(Ok(RelayStats {
                            a_to_b: a_to_b.total_bytes,
                            b_to_a: b_to_a.total_bytes,
                            used_fast_path: true,
                        }));
                    }

                    if !iter_ready {
                        break;
                    }
                }

                if (a_to_b.is_done() ^ b_to_a.is_done()) && !half_close_armed {
                    half_close_armed = true;
                    half_close_sleep
                        .as_mut()
                        .reset(Instant::now() + config.half_close_timeout);
                }

                if half_close_armed && half_close_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(ZurvanError::Timeout {
                        operation: "half-close",
                        duration: config.half_close_timeout,
                    }));
                }

                if made_progress {
                    active_since_arm = true;
                } else if idle_sleep.as_mut().poll(cx).is_ready() {
                    if active_since_arm {
                        active_since_arm = false;
                        idle_sleep
                            .as_mut()
                            .reset(Instant::now() + config.idle_timeout);
                        let _ = idle_sleep.as_mut().poll(cx);
                    } else {
                        return Poll::Ready(Err(ZurvanError::Timeout {
                            operation: "idle relay",
                            duration: config.idle_timeout,
                        }));
                    }
                }

                Poll::Pending
            });

            (&mut relay_fut).await?
        };

        if !handoff_to_fast_path {
            return Ok(phase_stats);
        }

        if let Some((up, down)) = fast_path.try_relay(a, b, counters, cancel).await? {
            return Ok(RelayStats {
                a_to_b: phase_stats.a_to_b.saturating_add(up),
                b_to_a: phase_stats.b_to_a.saturating_add(down),
                used_fast_path: true,
            });
        }

        try_fast_path = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfState {
    Active,
    ShuttingDown,
    Done,
}

struct HalfRelay {
    config: RelayConfig,
    state: HalfState,
    buf: Option<PooledBuf>,
    class: SizeClass,
    pos: usize,
    cap: usize,
    total_bytes: u64,
    saturated_streak: u8,
    last_activity: Instant,
    progressed_since_poll: bool,
    needs_flush: bool,
}

impl HalfRelay {
    fn new(config: RelayConfig, now: Instant) -> Self {
        Self {
            config,
            state: HalfState::Active,
            buf: None,
            class: config.initial_class,
            pos: 0,
            cap: 0,
            total_bytes: 0,
            saturated_streak: 0,
            last_activity: now,
            progressed_since_poll: false,
            needs_flush: false,
        }
    }

    const fn is_done(&self) -> bool {
        matches!(self.state, HalfState::Done)
    }

    const fn take_progress_flag(&mut self) -> bool {
        let progressed = self.progressed_since_poll;
        self.progressed_since_poll = false;
        progressed
    }

    fn ensure_buf(&mut self) -> &mut PooledBuf {
        if self.buf.is_none() {
            self.buf = Some(PooledBuf::acquire(self.class));
        }

        self.buf
            .get_or_insert_with(|| PooledBuf::acquire(self.class))
    }

    fn adapt_after_read(&mut self, bytes_read: usize) {
        let slab_size = self.class.bytes();

        if bytes_read >= (slab_size * 7) / 8 {
            self.last_activity = Instant::now();
            if self.class < self.config.max_class {
                self.saturated_streak = self.saturated_streak.saturating_add(1);
                if self.saturated_streak >= self.config.scale_up_streak {
                    self.class = self.class.scale_up(self.config.max_class);
                    self.saturated_streak = 0;
                }
            }
            return;
        }

        self.saturated_streak = 0;
        if self.class > self.config.initial_class {
            let now = Instant::now();
            if now.duration_since(self.last_activity) >= self.config.idle_shrink_after {
                self.class = self.config.initial_class;
                self.last_activity = now;
            }
        }
    }

    fn maybe_resize_slab(&mut self) {
        if self.pos == self.cap
            && let Some(existing) = &self.buf
            && existing.size_class() != self.class
        {
            self.buf = None;
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        counters: &TrafficCounters,
        is_up: bool,
        yield_for_handoff: bool,
    ) -> Poll<Result<bool>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.progressed_since_poll = false;

        loop {
            match self.state {
                HalfState::Done => return Poll::Ready(Ok(self.progressed_since_poll)),
                HalfState::ShuttingDown => match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.buf = None;
                        self.state = HalfState::Done;
                        self.progressed_since_poll = true;
                        return Poll::Ready(Ok(true));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(ZurvanError::Io(err))),
                    Poll::Pending => return Poll::Pending,
                },
                HalfState::Active => {
                    while self.pos < self.cap {
                        let Some(slab) = self.buf.as_ref() else {
                            self.pos = 0;
                            self.cap = 0;
                            break;
                        };
                        match Pin::new(&mut *writer).poll_write(cx, &slab[self.pos..self.cap]) {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(ZurvanError::Io(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "write zero bytes to peer stream",
                                ))));
                            }
                            Poll::Ready(Ok(written)) => {
                                self.pos += written;
                                self.total_bytes = self.total_bytes.saturating_add(written as u64);
                                self.progressed_since_poll = true;
                                self.needs_flush = true;
                                if is_up {
                                    counters.record_up(written as u64);
                                } else {
                                    counters.record_down(written as u64);
                                }
                            }
                            Poll::Ready(Err(err)) => {
                                return Poll::Ready(Err(ZurvanError::Io(err)));
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }

                    self.pos = 0;
                    self.cap = 0;
                    if yield_for_handoff && self.progressed_since_poll {
                        return Poll::Ready(Ok(true));
                    }
                    self.maybe_resize_slab();

                    let slab = self.ensure_buf();
                    let mut read_buf = ReadBuf::new(slab.as_mut_slice());
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                self.state = HalfState::ShuttingDown;
                                self.progressed_since_poll = true;
                            } else {
                                self.pos = 0;
                                self.cap = n;
                                self.progressed_since_poll = true;
                                if !yield_for_handoff {
                                    self.adapt_after_read(n);
                                }
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(ZurvanError::Io(err))),
                        Poll::Pending => {
                            if self.needs_flush {
                                match Pin::new(&mut *writer).poll_flush(cx) {
                                    Poll::Ready(Ok(())) => {
                                        self.needs_flush = false;
                                    }
                                    Poll::Pending => {}
                                    Poll::Ready(Err(err)) => {
                                        return Poll::Ready(Err(ZurvanError::Io(err)));
                                    }
                                }
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }
}
