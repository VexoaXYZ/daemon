pub mod backoff;
pub mod link;
pub mod tls;

pub use backoff::Backoff;
pub use link::{Link, LinkError, LinkEvent};

use std::time::Duration;

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

pub const LIVENESS_TIMEOUT: Duration = Duration::from_secs(45);
/// How long one message may take to write. A connection that has gone dead
/// without closing accepts nothing: past this the link is dropped and
/// dialled again, rather than everything that sends waiting behind it.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long dialling the gateway (TCP, TLS, WebSocket upgrade) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn control_url(host: &str, port: u16) -> String {
    if port == 443 {
        format!("wss://{host}/daemon/control")
    } else {
        format!("wss://{host}:{port}/daemon/control")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_url_omits_the_default_port() {
        assert_eq!(
            control_url("api.serveros.com", 443),
            "wss://api.serveros.com/daemon/control"
        );
        assert_eq!(
            control_url("localhost", 8443),
            "wss://localhost:8443/daemon/control"
        );
    }
}
