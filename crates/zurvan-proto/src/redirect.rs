use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use zurvan_common::{Address, BoxFuture, Inbound, Network, Result, SessionMeta};

use crate::inbound::SessionHandler;

#[derive(Debug, Clone)]
pub struct RedirectInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub fallback_dest: Option<Address>,
}

pub struct RedirectInbound {
    config: RedirectInboundConfig,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for RedirectInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .finish_non_exhaustive()
    }
}

impl RedirectInbound {
    pub const fn new(config: RedirectInboundConfig, handler: Arc<dyn SessionHandler>) -> Self {
        Self { config, handler }
    }
}

impl Inbound for RedirectInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.config.bind_addr).await?;
            info!(
                tag = %self.config.tag,
                addr = %self.config.bind_addr,
                "Redirect transparent inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (tcp, peer) = res?;
                        let orig_dst = zurvan_net::get_original_dst(&tcp)
                            .ok()
                            .map(Address::from_socket_addr);
                        let dest = self
                            .config
                            .fallback_dest
                            .clone()
                            .or(orig_dst)
                            .unwrap_or_else(|| Address::from_socket_addr(self.config.bind_addr));
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        let tag = self.config.tag.clone();
                        let meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                        tokio::spawn(async move {
                            if let Err(err) = handler.handle_tcp(meta, Box::new(tcp), conn_cancel).await {
                                debug!(tag = %tag, %peer, error = %err, "Redirect session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
