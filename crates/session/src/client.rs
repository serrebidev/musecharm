//! Session client boundary.
//!
//! The live client will: open a WebSocket to `wss://<noise host>/v1/noise`
//! with the per-VM bearer device token in an Authorization header, run the
//! Noise XX handshake, open the `POST /api/gadget/control` stream on the
//! Gadget service, send `link.register`, then loop: VM `link.invoke` in,
//! `link.result` out.
//!
//! The session built on this boundary lives in [`crate::live`]: the
//! multiplexed request/stream pump, chat send/subscribe, TTS and the
//! realtime voice protocol. The WebSocket itself lives in the app
//! crate; this crate stays transport-free and everything here is pure
//! protocol, unit-tested and loopback-tested against a fake VM.

use crate::link::{DeviceDescription, Invoke};
use crate::noise_xx::NoiseXXInitiator;
use crate::transport::NoiseTransport;
use serde_json::Value;

/// A message-oriented byte transport (one WebSocket binary message per
/// call). The Windows app will back this with a WebSocket client carrying
/// the Authorization header; the URL is
/// `wss://<host>/v1/noise?vm_id=<vm id>`.
pub trait MessageTransport {
    type Error: std::error::Error + Send + Sync + 'static;
    fn send_message(&mut self, message: &[u8]) -> std::result::Result<(), Self::Error>;
    /// Next inbound message, or `Ok(None)` when the peer closed cleanly.
    fn recv_message(&mut self) -> std::result::Result<Option<Vec<u8>>, Self::Error>;
    /// Bounded wait for one inbound message, for the synchronous live
    /// session's pump loops. The default implementation cannot time out
    /// (it blocks in `recv_message`); transports that can (the app's
    /// WebSocket) override it.
    fn poll_message(
        &mut self,
        _timeout: std::time::Duration,
    ) -> std::result::Result<Poll, Self::Error> {
        match self.recv_message()? {
            Some(message) => Ok(Poll::Message(message)),
            None => Ok(Poll::Closed),
        }
    }
}

/// The outcome of a bounded inbound wait ([`MessageTransport::poll_message`]).
#[derive(Debug)]
pub enum Poll {
    Message(Vec<u8>),
    Timeout,
    Closed,
}

/// Handles one registered command invocation. Implementations must only
/// ever see commands that were registered (see
/// [`crate::link::ALLOWED_COMMANDS`]); unknown commands are answered with
/// an error result by the session loop, never dispatched.
pub trait CommandHandler {
    /// Returns the result object merged into the `link.result` message,
    /// e.g. `{"ok": true, "payload": ...}`.
    fn run_command(&mut self, invoke: &Invoke) -> Value;
}

/// Why a session ended, mirroring the reference's `Outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Connection ended; reconnect normally.
    Closed,
    /// Edge refused the VM bearer; re-fetch VMs.
    AuthRejected,
    /// Authenticated but not allowed right now (register rejected).
    Forbidden,
    /// The Muse removed this device.
    Unpaired,
    /// Local stop requested.
    Stopped,
}

/// Runs the Noise XX handshake over `transport` and returns the encrypted
/// transport plus the VM's static public key. The handshake messages are
/// the raw Noise messages, one per WebSocket message, as in the reference.
pub fn run_handshake<T: MessageTransport>(
    transport: &mut T,
) -> std::result::Result<(NoiseTransport, [u8; 32]), Box<dyn std::error::Error + Send + Sync>> {
    type BoxErr = Box<dyn std::error::Error + Send + Sync>;
    let mut initiator = NoiseXXInitiator::new();
    initiator.initialize()?;
    let msg1 = initiator.write_message1()?;
    transport.send_message(&msg1).map_err(|e| -> BoxErr { Box::new(e) })?;
    let msg2 = transport
        .recv_message()
        .map_err(|e| -> BoxErr { Box::new(e) })?
        .ok_or_else(|| crate::noise_xx::NoiseError("peer closed during handshake".into()))?;
    initiator.read_message2(&msg2)?;
    let remote_static = initiator
        .remote_static_public_key()
        .ok_or_else(|| crate::noise_xx::NoiseError("no remote static key after message 2".into()))?;
    let msg3 = initiator.write_message3()?;
    transport.send_message(&msg3).map_err(|e| -> BoxErr { Box::new(e) })?;
    let (send, recv) = initiator.split()?;
    Ok((NoiseTransport::new(send, recv), remote_static))
}

/// Builds the (still unimplemented) live session's registration step:
/// the encoded `link.register` control message for `device`, checked
/// against the outbound size budget the VM documents.
pub fn build_register_frame(
    device: &DeviceDescription,
    request_id: &str,
) -> std::result::Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let message = device.register_message(request_id)?;
    let frame = crate::link::encode_message(&message);
    if frame.len() > crate::link::MAX_CONTROL_MESSAGE_BYTES {
        return Err(crate::noise_xx::NoiseError("link.register exceeds the VM's control message budget".into()).into());
    }
    Ok(frame)
}

/// Answers an invoke with a handler, or with the standard error result for
/// a command that was never registered. Returns the `link.result` value.
///
/// Refused at invoke time, whatever the registration says: `system.run`
/// and every `file.*` command (the scope lock), and any command that was
/// not registered. `device.guide` is answered from the description's
/// guide, as in the reference, without reaching the handler.
pub fn dispatch_invoke<H: CommandHandler>(handler: &mut H, device: &DeviceDescription, invoke: &Invoke) -> Value {
    if invoke.command == "system.run" || invoke.command.starts_with("file.") {
        let result = serde_json::json!({"ok": false, "error": "command not available on this device"});
        return invoke.result_message(&result);
    }
    if invoke.command == "device.guide" {
        if let Some(_guide) = &device.guide {
            let result = serde_json::json!({"ok": true, "payload": crate::link::guide_payload()});
            return invoke.result_message(&result);
        }
    }
    if !device.commands.contains_key(&invoke.command) {
        let result = serde_json::json!({"ok": false, "error": "unknown command"});
        return invoke.result_message(&result);
    }
    let result = handler.run_command(invoke);
    invoke.result_message(&result)
}
