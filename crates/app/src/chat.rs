//! Chat state for the UI: a thin adapter over the live session
//! manager ([`crate::live`]).
//!
//! Sends go to the session thread as commands and are reported
//! honestly: without device tokens the send is refused as not paired;
//! with tokens but no connection yet, the session thread answers with
//! a "not connected" error event if the message cannot go out. The
//! transcript never shows a message as sent when it was not: the
//! session thread echoes a user message back only after the VM
//! acknowledged it.

use std::fmt;
use std::sync::mpsc::Sender;

use crate::live::{LiveCommand, LiveHandle};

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

pub struct ChatService {
    /// Device tokens are stored (pairing completed at some point).
    pub paired: bool,
    /// A live session is connected right now (set from session events).
    pub connected: bool,
    live: Option<LiveHandle>,
}

impl ChatService {
    pub fn new(paired: bool) -> Self {
        ChatService { paired, connected: false, live: None }
    }

    pub fn attach_live(&mut self, live: LiveHandle) {
        self.live = Some(live);
    }

    pub fn live_commands(&self) -> Option<Sender<LiveCommand>> {
        self.live.as_ref().map(|live| live.commands.clone())
    }

    pub fn shutdown_live(&self) {
        if let Some(live) = &self.live {
            live.shutdown();
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// The connection status line for the main window. Never claims a
    /// connection that does not exist.
    pub fn status_text(&self) -> String {
        if self.connected {
            "Connected to Muse".to_string()
        } else if self.paired {
            "Paired, not connected.".to_string()
        } else {
            "Not paired. Open Settings, enter your SDK token, and choose Pair.".to_string()
        }
    }

    /// Queues one chat message with the session thread. The reply
    /// arrives asynchronously over the chat subscription (the session
    /// thread forwards it as live events); the send itself is only
    /// refused up front when there is provably nowhere for it to go.
    pub fn send(&mut self, text: &str) -> Result<(), SendError> {
        if !self.paired {
            return Err(SendError::NotPaired);
        }
        match self.live_commands() {
            Some(commands) => commands
                .send(LiveCommand::SendChat { text: text.to_string() })
                .map_err(|_| SendError::NotConnected),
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
    fn paired_without_live_says_not_connected() {
        let mut chat = ChatService::new(true);
        assert_eq!(chat.send("hello"), Err(SendError::NotConnected));
        assert_eq!(chat.status_text(), "Paired, not connected.");
    }

    #[test]
    fn connected_status_text() {
        let mut chat = ChatService::new(true);
        chat.connected = true;
        assert!(chat.is_connected());
        assert_eq!(chat.status_text(), "Connected to Muse");
    }
}
