//! Chat state and the send path.
//!
//! Sending is wired to the session crate's transport boundary
//! ([`musecharm_session::client::MessageTransport`] plus
//! `client::run_handshake`): a live link is a `MessageTransport` carrying
//! WebSocket binary messages to the VM, over which the Noise transport
//! issues `POST /chat/stream`. No live link can exist until pairing has
//! produced a device token, so in this slice `link` is always `None` and
//! `send` reports exactly why instead of pretending a message went out.
//! The transcript never shows a message as sent when it was not.

use std::fmt;

/// Why a chat message could not be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// No device tokens stored: the charm has never been paired.
    NotPaired,
    /// Paired, but no live VM session is connected right now.
    NotConnected,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::NotPaired => write!(f, "not paired: open Settings and pair first"),
            SendError::NotConnected => write!(f, "not connected to Muse"),
        }
    }
}
impl std::error::Error for SendError {}

/// One live chat link to the VM. Implementors back this with the session
/// crate's `MessageTransport` + Noise transport (see the module docs);
/// the WebSocket implementation lands with the first paired device token.
pub trait ChatLink {
    /// Sends one chat message and returns the assistant's reply text.
    fn send_chat(&mut self, text: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>>;
}

pub struct ChatService {
    /// Device tokens are stored (pairing completed at some point).
    pub paired: bool,
    link: Option<Box<dyn ChatLink>>,
}

impl ChatService {
    pub fn new(paired: bool) -> Self {
        ChatService { paired, link: None }
    }

    pub fn is_connected(&self) -> bool {
        self.link.is_some()
    }

    /// The connection status line for the main window. Never claims a
    /// connection that does not exist.
    pub fn status_text(&self) -> String {
        if self.is_connected() {
            "Connected to Muse".to_string()
        } else if self.paired {
            "Paired, not connected. The live session arrives with the connection slice.".to_string()
        } else {
            "Not paired. Open Settings, enter your SDK token, and choose Pair.".to_string()
        }
    }

    /// Attaches a live link (used once the WebSocket transport exists).
    #[allow(dead_code)]
    pub fn attach_link(&mut self, link: Box<dyn ChatLink>) {
        self.link = Some(link);
    }

    pub fn send(&mut self, text: &str) -> Result<String, SendError> {
        match self.link.as_mut() {
            Some(link) => link.send_chat(text).map_err(|_| SendError::NotConnected),
            None if !self.paired => Err(SendError::NotPaired),
            None => Err(SendError::NotConnected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpaired_send_says_not_paired() {
        let mut chat = ChatService::new(false);
        assert_eq!(chat.send("hello"), Err(SendError::NotPaired));
        assert!(chat.status_text().starts_with("Not paired"));
        assert!(!chat.is_connected());
    }

    #[test]
    fn paired_without_link_says_not_connected() {
        let mut chat = ChatService::new(true);
        assert_eq!(chat.send("hello"), Err(SendError::NotConnected));
        assert!(chat.status_text().starts_with("Paired, not connected"));
    }

    struct EchoLink;
    impl ChatLink for EchoLink {
        fn send_chat(&mut self, text: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
            Ok(format!("reply: {text}"))
        }
    }

    #[test]
    fn attached_link_round_trips() {
        let mut chat = ChatService::new(true);
        chat.attach_link(Box::new(EchoLink));
        assert!(chat.is_connected());
        assert_eq!(chat.send("hi").unwrap(), "reply: hi");
        assert_eq!(chat.status_text(), "Connected to Muse");
    }
}
