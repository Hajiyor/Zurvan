use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxFuture, FastPathHook, ProxyStream, Result, TrafficCounters};

#[derive(Debug, Clone, Copy)]
pub struct LinuxSpliceFastPath {
    pub pipe_capacity: usize,

    pub chunk_size: usize,
}

impl Default for LinuxSpliceFastPath {
    fn default() -> Self {
        Self {
            pipe_capacity: 256 * 1024,
            chunk_size: 256 * 1024,
        }
    }
}

impl FastPathHook for LinuxSpliceFastPath {
    fn supports_fast_path(&self) -> bool {
        cfg!(target_os = "linux")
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
        B: ProxyStream,
    {
        #[cfg(target_os = "linux")]
        {
            let pipe_cap = self.pipe_capacity;
            let chunk = self.chunk_size;
            if a.as_tcp_stream().is_some() && b.as_tcp_stream().is_some() {
                return Box::pin(async move {
                    let (Some(a_tcp), Some(b_tcp)) = (a.as_tcp_stream(), b.as_tcp_stream()) else {
                        return Ok(None);
                    };
                    let (up, down) = linux_impl::splice_bidirectional_tcp(
                        a_tcp, b_tcp, pipe_cap, chunk, counters, cancel,
                    )
                    .await?;
                    Ok(Some((up, down)))
                });
            }
            let (Some(a_fd), Some(b_fd)) = (a.splice_raw_fd(), b.splice_raw_fd()) else {
                return Box::pin(async { Ok(None) });
            };
            Box::pin(async move {
                let (up, down) =
                    linux_impl::splice_bidirectional(a_fd, b_fd, pipe_cap, chunk, counters, cancel)
                        .await?;
                Ok(Some((up, down)))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (a, b, counters, cancel);
            Box::pin(async { Ok(None) })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::cell::RefCell;
    use std::io;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;
    use zurvan_common::{Result, TrafficCounters, ZurvanError};

    const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;

    fn dup_fd(fd: RawFd) -> io::Result<OwnedFd> {
        #[allow(unsafe_code)]
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            Err(io::Error::last_os_error())
        } else {
            #[allow(unsafe_code)]
            Ok(unsafe { OwnedFd::from_raw_fd(dup) })
        }
    }

    struct PipePair {
        read_fd: RawFd,
        write_fd: RawFd,
        capacity: usize,
    }

    const MAX_TLS_PIPES: usize = 2;
    const MAX_POOLED_PIPES: usize = 16;
    const COUNTER_FLUSH_BYTES: u64 = 256 * 1024;
    static PIPE_POOL: std::sync::OnceLock<std::sync::Mutex<Vec<PipePair>>> =
        std::sync::OnceLock::new();

    thread_local! {
        static LOCAL_PIPES: RefCell<Vec<PipePair>> = const { RefCell::new(Vec::new()) };
    }

    impl PipePair {
        fn acquire(capacity: usize) -> io::Result<Self> {
            let local = LOCAL_PIPES.with(|cell| {
                let mut v = cell.borrow_mut();
                v.iter()
                    .rposition(|p| p.capacity == capacity)
                    .or_else(|| v.len().checked_sub(1))
                    .map(|pos| v.swap_remove(pos))
            });
            if let Some(p) = local {
                return Ok(p);
            }
            let pool = PIPE_POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(64)));
            if let Ok(mut guard) = pool.lock()
                && let Some(pos) = guard
                    .iter()
                    .rposition(|p| p.capacity == capacity)
                    .or_else(|| guard.len().checked_sub(1))
            {
                return Ok(guard.swap_remove(pos));
            }
            Self::new(capacity)
        }

        fn release_clean(self) {
            let overflow = LOCAL_PIPES.with(|cell| {
                let mut v = cell.borrow_mut();
                if v.len() < MAX_TLS_PIPES {
                    v.push(self);
                    None
                } else {
                    Some(self)
                }
            });
            if let Some(pipe) = overflow {
                let pool = PIPE_POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(64)));
                if let Ok(mut guard) = pool.lock()
                    && guard.len() < MAX_POOLED_PIPES
                {
                    guard.push(pipe);
                }
            }
        }

        fn new(capacity: usize) -> io::Result<Self> {
            let mut fds = [0 as RawFd; 2];

            #[allow(unsafe_code)]
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut actual_capacity = capacity;
            if let Ok(cap_i32) = libc::c_int::try_from(capacity) {
                #[allow(unsafe_code)]
                let set_rc = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, cap_i32) };
                if set_rc > 0 {
                    actual_capacity = set_rc as usize;
                } else {
                    #[allow(unsafe_code)]
                    let get_rc = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
                    if get_rc > 0 {
                        actual_capacity = get_rc as usize;
                    }
                }
            }
            let pair = Self {
                read_fd: fds[0],
                write_fd: fds[1],
                capacity: actual_capacity,
            };
            Ok(pair)
        }
    }

    impl Drop for PipePair {
        fn drop(&mut self) {
            #[allow(unsafe_code)]
            unsafe {
                libc::close(self.read_fd);
                libc::close(self.write_fd);
            }
        }
    }

    fn splice_once(in_fd: RawFd, out_fd: RawFd, len: usize) -> io::Result<usize> {
        #[allow(unsafe_code)]
        let n = unsafe {
            libc::splice(
                in_fd,
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                len,
                SPLICE_FLAGS,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn shutdown_wr(fd: RawFd) {
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
    }

    #[inline]
    fn flush_counter(counters: &TrafficCounters, is_up: bool, pending: &mut u64) {
        if *pending > 0 {
            if is_up {
                counters.record_up(*pending);
            } else {
                counters.record_down(*pending);
            }
            *pending = 0;
        }
    }

    pub(super) async fn splice_bidirectional_tcp(
        a: &TcpStream,
        b: &TcpStream,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        cancel: &CancellationToken,
    ) -> Result<(u64, u64)> {
        let a_to_b = splice_one_way_tcp(a, b, pipe_cap, chunk_size, counters, true, true, cancel);
        let b_to_a = splice_one_way_tcp(b, a, pipe_cap, chunk_size, counters, false, false, cancel);
        tokio::try_join!(a_to_b, b_to_a)
    }

    #[allow(clippy::too_many_arguments)]
    async fn splice_one_way_tcp(
        src: &TcpStream,
        dst: &TcpStream,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        is_up: bool,
        eager_pipe: bool,
        cancel: &CancellationToken,
    ) -> Result<u64> {
        struct CounterFlushGuard<'a> {
            counters: &'a TrafficCounters,
            is_up: bool,
            pending: u64,
        }
        impl Drop for CounterFlushGuard<'_> {
            fn drop(&mut self) {
                flush_counter(self.counters, self.is_up, &mut self.pending);
            }
        }

        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let mut total = 0_u64;
        let mut pending_guard = CounterFlushGuard {
            counters,
            is_up,
            pending: 0,
        };
        let mut in_pipe = 0_usize;
        let mut pipe: Option<PipePair> = if eager_pipe {
            Some(PipePair::acquire(pipe_cap)?)
        } else {
            None
        };

        let res: Result<u64> = 'relay: loop {
            while in_pipe > 0 {
                let Some(ref p) = pipe else {
                    break;
                };
                match dst.try_io(Interest::WRITABLE, || {
                    splice_once(p.read_fd, dst_fd, in_pipe)
                }) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        pending_guard.pending =
                            pending_guard.pending.saturating_add(written as u64);
                        if pending_guard.pending >= COUNTER_FLUSH_BYTES {
                            flush_counter(counters, is_up, &mut pending_guard.pending);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        flush_counter(counters, is_up, &mut pending_guard.pending);
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                            res = dst.writable() => if let Err(e) = res {
                                break 'relay Err(ZurvanError::Io(e));
                            },
                        }
                    }
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }
            }

            if pipe.is_none() {
                flush_counter(counters, is_up, &mut pending_guard.pending);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                    res = src.readable() => if let Err(e) = res {
                        break 'relay Err(ZurvanError::Io(e));
                    },
                }
                pipe = Some(PipePair::acquire(pipe_cap)?);
            }
            let Some(ref p) = pipe else {
                break 'relay Ok(total);
            };
            let target_chunk = chunk_size.min(p.capacity);

            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, p.write_fd, target_chunk)
            }) {
                Ok(0) => {
                    shutdown_wr(dst_fd);
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    flush_counter(counters, is_up, &mut pending_guard.pending);
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                        res = src.readable() => if let Err(e) = res {
                            break 'relay Err(ZurvanError::Io(e));
                        },
                    }
                }
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }
        };

        drop(pending_guard);
        if let Some(p) = pipe
            && in_pipe == 0
        {
            p.release_clean();
        }
        res
    }

    pub(super) async fn splice_bidirectional(
        a_fd: RawFd,
        b_fd: RawFd,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        cancel: &CancellationToken,
    ) -> Result<(u64, u64)> {
        let register_dup = |fd: RawFd| -> Result<AsyncFd<OwnedFd>> {
            let owned = dup_fd(fd)?;

            #[allow(unsafe_code)]
            unsafe { AsyncFd::register(owned) }
                .map_err(|err| ZurvanError::Other(format!("AsyncFd register failed: {err}")))
        };

        let a_async = register_dup(a_fd)?;
        let b_async = register_dup(b_fd)?;

        let a_to_b = splice_one_way(
            &a_async, &b_async, pipe_cap, chunk_size, counters, true, cancel,
        );
        let b_to_a = splice_one_way(
            &b_async, &a_async, pipe_cap, chunk_size, counters, false, cancel,
        );

        tokio::try_join!(a_to_b, b_to_a)
    }

    async fn splice_one_way(
        src: &AsyncFd<OwnedFd>,
        dst: &AsyncFd<OwnedFd>,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        is_up: bool,
        cancel: &CancellationToken,
    ) -> Result<u64> {
        let pipe = PipePair::acquire(pipe_cap)?;
        let mut total = 0_u64;
        let mut in_pipe = 0_usize;

        let res: Result<u64> = 'relay: loop {
            while in_pipe > 0 {
                match splice_once(pipe.read_fd, dst.as_raw_fd(), in_pipe) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        if is_up {
                            counters.record_up(written as u64);
                        } else {
                            counters.record_down(written as u64);
                        }
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }

                let mut guard = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                    res = dst.writable() => match res {
                        Ok(g) => g,
                        Err(e) => break 'relay Err(ZurvanError::Io(e)),
                    },
                };
                match splice_once(pipe.read_fd, dst.as_raw_fd(), in_pipe) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        if is_up {
                            counters.record_up(written as u64);
                        } else {
                            counters.record_down(written as u64);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                    }
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }
            }

            match splice_once(src.as_raw_fd(), pipe.write_fd, chunk_size) {
                Ok(0) => {
                    shutdown_wr(dst.as_raw_fd());
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }

            let mut guard = tokio::select! {
                biased;
                () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                res = src.readable() => match res {
                    Ok(g) => g,
                    Err(e) => break 'relay Err(ZurvanError::Io(e)),
                },
            };
            match splice_once(src.as_raw_fd(), pipe.write_fd, chunk_size) {
                Ok(0) => {
                    shutdown_wr(dst.as_raw_fd());
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                }
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }
        };

        if in_pipe == 0 {
            pipe.release_clean();
        }
        res
    }
}
