use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxedStream, Result, ZurvanError};

pub const REVERSE_MAGIC: [u8; 4] = *b"ZREV";

#[derive(Debug, Clone)]
pub struct ReversePortalConfig {
    pub tag: String,
    pub domain: String,
}

#[derive(Debug, Clone)]
pub struct ReverseBridgeConfig {
    pub tag: String,
    pub domain: String,
    pub portal_outbound_tag: String,
    pub target_inbound_tag: String,
    pub reconnect_interval: Duration,
}

pub struct ReversePortal {
    config: ReversePortalConfig,
    bridges: Arc<DashMap<String, mpsc::Sender<BoxedStream>>>,
    pool_tx: mpsc::Sender<BoxedStream>,
    pool_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<BoxedStream>>>,
}

impl std::fmt::Debug for ReversePortal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReversePortal")
            .field("tag", &self.config.tag)
            .field("domain", &self.config.domain)
            .finish_non_exhaustive()
    }
}

impl ReversePortal {
    pub fn new(config: ReversePortalConfig) -> Self {
        let (pool_tx, pool_rx) = mpsc::channel(64);
        Self {
            config,
            bridges: Arc::new(DashMap::new()),
            pool_tx,
            pool_rx: Arc::new(tokio::sync::Mutex::new(pool_rx)),
        }
    }

    pub async fn push_bridge_stream(&self, stream: BoxedStream) -> Result<()> {
        self.pool_tx
            .send(stream)
            .await
            .map_err(|_| ZurvanError::Closed("reverse portal pool closed"))
    }

    pub async fn pop_bridge_stream(&self, timeout: Duration) -> Result<BoxedStream> {
        let mut rx = self.pool_rx.lock().await;
        tokio::time::timeout(timeout, rx.recv())
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "reverse_portal_pop",
                duration: timeout,
            })?
            .ok_or(ZurvanError::Closed("reverse portal pool closed"))
    }

    pub fn tag(&self) -> &str {
        &self.config.tag
    }

    pub fn domain(&self) -> &str {
        &self.config.domain
    }

    pub fn register_bridge(&self, bridge_id: String) -> mpsc::Receiver<BoxedStream> {
        let (tx, rx) = mpsc::channel(64);
        self.bridges.insert(bridge_id, tx);
        rx
    }

    pub async fn dispatch_to_bridge(&self, stream: BoxedStream) -> Result<()> {
        let sender = self
            .bridges
            .get(&self.config.domain)
            .map(|e| e.value().clone())
            .or_else(|| self.bridges.iter().next().map(|e| e.value().clone()))
            .ok_or_else(|| {
                ZurvanError::Protocol(format!(
                    "reverse portal '{}' has no connected bridge",
                    self.config.tag
                ))
            })?;
        sender
            .send(stream)
            .await
            .map_err(|_| ZurvanError::Closed("reverse bridge channel closed"))
    }

    pub async fn dispatch_to_bridge_by_id(
        &self,
        bridge_id: &str,
        stream: BoxedStream,
    ) -> Result<()> {
        let sender = self
            .bridges
            .get(bridge_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| {
                ZurvanError::Protocol(format!(
                    "reverse portal '{}' has no connected bridge '{bridge_id}'",
                    self.config.tag
                ))
            })?;
        sender
            .send(stream)
            .await
            .map_err(|_| ZurvanError::Closed("reverse bridge channel closed"))
    }
}

pub async fn write_reverse_handshake<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    domain: &str,
) -> Result<()> {
    let dom_len = u16::try_from(domain.len()).map_err(|_| {
        ZurvanError::Protocol("reverse handshake domain exceeds 65535 bytes".into())
    })?;
    let mut hdr = Vec::with_capacity(6 + domain.len());
    hdr.extend_from_slice(&REVERSE_MAGIC);
    hdr.extend_from_slice(&dom_len.to_be_bytes());
    hdr.extend_from_slice(domain.as_bytes());
    writer.write_all(&hdr).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_reverse_handshake<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<String> {
    let mut hdr = [0_u8; 6];
    reader.read_exact(&mut hdr).await?;
    if hdr[..4] != REVERSE_MAGIC {
        return Err(ZurvanError::Protocol(
            "invalid reverse proxy handshake magic".into(),
        ));
    }
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    let mut dom = vec![0_u8; len];
    reader.read_exact(&mut dom).await?;
    String::from_utf8(dom)
        .map_err(|e| ZurvanError::Protocol(format!("invalid reverse domain utf8: {e}")))
}

pub async fn run_reverse_bridge_loop<F, Fut>(
    config: ReverseBridgeConfig,
    cancel: CancellationToken,
    mut on_dial: F,
) where
    F: FnMut(String) -> Fut + Send,
    Fut: std::future::Future<Output = Result<()>> + Send,
{
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = on_dial(config.domain.clone()) => {
                if res.is_err() {
                    tokio::time::sleep(config.reconnect_interval).await;
                }
            }
        }
    }
}
