use tokio_util::sync::CancellationToken;

use crate::session::SessionId;

#[derive(Debug, Clone)]
pub struct RootCancellation {
    token: CancellationToken,
}

impl Default for RootCancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl RootCancellation {
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
        }
    }

    pub fn child_service(&self, name: impl Into<String>) -> ServiceCancellation {
        ServiceCancellation {
            name: name.into(),
            token: self.token.child_token(),
        }
    }

    pub fn cancel(&self) {
        self.token.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

#[derive(Debug, Clone)]
pub struct ServiceCancellation {
    name: String,
    token: CancellationToken,
}

impl ServiceCancellation {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn child_connection(&self, session_id: SessionId) -> ConnectionCancellation {
        ConnectionCancellation {
            session_id,
            token: self.token.child_token(),
        }
    }

    pub fn cancel(&self) {
        self.token.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionCancellation {
    session_id: SessionId,
    token: CancellationToken,
}

impl ConnectionCancellation {
    pub const fn from_token(session_id: SessionId, token: CancellationToken) -> Self {
        Self { session_id, token }
    }

    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn split_halves(&self) -> (HalfCancellation, HalfCancellation) {
        let read_half = HalfCancellation {
            direction: HalfDirection::Read,
            token: self.token.child_token(),
        };
        let write_half = HalfCancellation {
            direction: HalfDirection::Write,
            token: self.token.child_token(),
        };
        (read_half, write_half)
    }

    pub fn cancel(&self) {
        self.token.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalfDirection {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct HalfCancellation {
    direction: HalfDirection,
    token: CancellationToken,
}

impl HalfCancellation {
    pub const fn direction(&self) -> HalfDirection {
        self.direction
    }

    pub fn cancel(&self) {
        self.token.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}
