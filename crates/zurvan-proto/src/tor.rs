use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, Result, SessionMeta, ZurvanError,
};

use crate::proxy_outbound::{Socks5Outbound, Socks5OutboundConfig};

#[derive(Debug, Clone)]
pub struct TorOutboundConfig {
    pub tag: String,
    pub executable_path: Option<PathBuf>,
    pub data_directory: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub torrc: BTreeMap<String, String>,
    pub socks_addr: SocketAddr,
    pub connect_timeout: Duration,
}

impl Default for TorOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "tor".to_owned(),
            executable_path: None,
            data_directory: None,
            extra_args: Vec::new(),
            torrc: BTreeMap::new(),
            socks_addr: SocketAddr::from(([127, 0, 0, 1], 9050)),
            connect_timeout: Duration::from_secs(30),
        }
    }
}

pub struct TorOutbound {
    config: TorOutboundConfig,
    socks: Socks5Outbound,
    child: Arc<Mutex<Option<tokio::process::Child>>>,
}

impl std::fmt::Debug for TorOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorOutbound")
            .field("tag", &self.config.tag)
            .field("socks_addr", &self.config.socks_addr)
            .finish_non_exhaustive()
    }
}

impl TorOutbound {
    pub fn new(config: TorOutboundConfig) -> Self {
        let socks = Socks5Outbound::new(Socks5OutboundConfig {
            tag: config.tag.clone(),
            server: config.socks_addr.ip().to_string(),
            server_port: config.socks_addr.port(),
            username: None,
            password: None,
            connect_timeout: config.connect_timeout,
        });
        Self {
            config,
            socks,
            child: Arc::new(Mutex::new(None)),
        }
    }

    pub fn build_tor_args(&self) -> Vec<String> {
        let mut args = vec![
            "--SocksPort".to_owned(),
            self.config.socks_addr.to_string(),
        ];
        if let Some(ref dir) = self.config.data_directory {
            args.push("--DataDirectory".to_owned());
            args.push(dir.display().to_string());
        }
        for (k, v) in &self.config.torrc {
            args.push(format!("--{k}"));
            args.push(v.clone());
        }
        args.extend(self.config.extra_args.iter().cloned());
        args
    }

    async fn ensure_running(&self) -> Result<()> {
        if tokio::net::TcpStream::connect(self.config.socks_addr)
            .await
            .is_ok()
        {
            return Ok(());
        }
        let mut guard = self.child.lock().await;
        if guard.is_none() {
            let exe = self
                .config
                .executable_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("tor"));
            let mut cmd = tokio::process::Command::new(exe);
            cmd.args(self.build_tor_args())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let spawned = cmd.spawn().map_err(|e| {
                ZurvanError::Other(format!(
                    "failed to launch tor process for '{}': {e}",
                    self.config.tag
                ))
            })?;
            *guard = Some(spawned);
        }
        drop(guard);
        let deadline = tokio::time::Instant::now() + self.config.connect_timeout;
        while tokio::time::Instant::now() < deadline {
            {
                let mut guard = self.child.lock().await;
                if let Some(child) = guard.as_mut()
                    && let Ok(Some(status)) = child.try_wait()
                {
                    *guard = None;
                    return Err(ZurvanError::Protocol(format!(
                        "tor process for '{}' exited prematurely with status {status}",
                        self.config.tag
                    )));
                }
            }
            if tokio::net::TcpStream::connect(self.config.socks_addr)
                .await
                .is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(ZurvanError::Timeout {
            operation: "tor_socks_bootstrap",
            duration: self.config.connect_timeout,
        })
    }
}

impl Drop for TorOutbound {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.try_lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.start_kill();
        }
    }
}

impl Outbound for TorOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            self.ensure_running().await?;
            self.socks.dial_tcp(meta).await
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "Tor network only relays TCP streams".into(),
            ))
        })
    }
}
