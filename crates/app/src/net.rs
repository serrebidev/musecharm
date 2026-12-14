//! Network transports for the live session, all native Windows:
//!
//! - [`WsTransport`]: the Noise WebSocket (`wss://<host>/v1/noise`),
//!   via tungstenite + rustls, carrying the per-VM bearer in the
//!   upgrade's Authorization header. A short socket read timeout backs
//!   the session crate's bounded `poll_message`.
//! - The Muse device API (`fetch_vms`, token refresh) over plain HTTPS
//!   via ureq + the OS TLS stack. Redirects are followed only within
//!   the same origin, as the SDK's `muse_api` requires for any request
//!   that carries a token.

use std::io::{ErrorKind, Read as _};
use std::net::TcpStream;
use std::time::Duration;

use musecharm_session::client::{MessageTransport, Poll};
use musecharm_session::live::{VmInfo, API_BASE, FETCH_PATH, REFRESH_PATH};
use serde_json::Value;
use tungstenite::client::IntoClientRequest;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

#[derive(Debug)]
pub struct NetError(pub String);

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for NetError {}

fn net_err(message: impl Into<String>) -> NetError {
    NetError(message.into())
}

/// Why a WebSocket connect failed, split the way the reference splits
/// upgrade rejections: 401 = the bearer was refused (re-fetch VMs /
/// refresh), anything else = try again later.
#[derive(Debug)]
pub enum ConnectError {
    AuthRejected,
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::AuthRejected => write!(f, "the VM refused the connection (HTTP 401)"),
            ConnectError::Other(message) => write!(f, "{message}"),
        }
    }
}
impl std::error::Error for ConnectError {}

pub struct WsTransport {
    ws: WebSocket<MaybeTlsStream<TcpStream>>,
}

impl WsTransport {
    /// Connects and upgrades. `bearer` is the per-VM auth token from
    /// `fetch_vms`; it is sent once, in the upgrade header, and never
    /// logged.
    pub fn connect(url: &str, bearer: &str) -> Result<WsTransport, ConnectError> {
        let mut request = url
            .into_client_request()
            .map_err(|e| ConnectError::Other(format!("bad noise URL: {e}")))?;
        request.headers_mut().insert(
            "Authorization",
            format!("Bearer {bearer}")
                .parse()
                .map_err(|_| ConnectError::Other("bad bearer header".to_string()))?,
        );
        let (ws, _response) = tungstenite::connect(request).map_err(|e| match e {
            tungstenite::Error::Http(response) => {
                if response.status().as_u16() == 401 {
                    ConnectError::AuthRejected
                } else {
                    ConnectError::Other(format!(
                        "the VM refused the connection (HTTP {})",
                        response.status().as_u16()
                    ))
                }
            }
            other => ConnectError::Other(format!("could not connect to the VM: {other}")),
        })?;
        match ws.get_ref() {
            MaybeTlsStream::Plain(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            }
            MaybeTlsStream::Rustls(stream) => {
                let _ = stream.sock.set_read_timeout(Some(Duration::from_millis(200)));
            }
            _ => {}
        }
        Ok(WsTransport { ws })
    }
}

impl MessageTransport for WsTransport {
    type Error = NetError;

    fn send_message(&mut self, message: &[u8]) -> Result<(), NetError> {
        self.ws
            .send(Message::Binary(message.to_vec().into()))
            .map_err(|e| net_err(format!("websocket send failed: {e}")))
    }

    fn recv_message(&mut self) -> Result<Option<Vec<u8>>, NetError> {
        loop {
            match self.ws.read() {
                Ok(Message::Binary(data)) => return Ok(Some(data.to_vec())),
                Ok(Message::Close(_)) => return Ok(None),
                Ok(Message::Ping(payload)) => {
                    let _ = self.ws.send(Message::Pong(payload));
                }
                Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                Ok(Message::Text(_)) => {
                    return Err(net_err("Noise handshake got a text frame"));
                }
                Err(tungstenite::Error::Io(e))
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => return Err(net_err(format!("websocket read failed: {e}"))),
            }
        }
    }

    fn poll_message(&mut self, _timeout: Duration) -> Result<Poll, NetError> {
        // The socket read timeout (200 ms) bounds each read; the
        // session's own deadline logic runs between polls.
        match self.ws.read() {
            Ok(Message::Binary(data)) => Ok(Poll::Message(data.to_vec())),
            Ok(Message::Close(_)) => Ok(Poll::Closed),
            Ok(Message::Ping(payload)) => {
                let _ = self.ws.send(Message::Pong(payload));
                Ok(Poll::Timeout)
            }
            Ok(_) => Ok(Poll::Timeout),
            Err(tungstenite::Error::Io(e))
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                Ok(Poll::Timeout)
            }
            Err(tungstenite::Error::ConnectionClosed) => Ok(Poll::Closed),
            Err(e) => Err(net_err(format!("websocket read failed: {e}"))),
        }
    }
}

// -- Muse device API (HTTPS) -----------------------------------------------

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .redirects(0) // followed manually, same-origin only
        .build()
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{host}"))
}

/// GETs with the bearer, following at most 5 redirects and only within
/// the request's origin. Returns (status, body); a transport failure
/// gives status None, as in `fetch_vms_with_status`.
fn get_with_bearer(url: &str, bearer: &str) -> (Option<u16>, Vec<u8>) {
    let agent = agent();
    let mut current = url.to_string();
    for _ in 0..=5 {
        let request = agent
            .get(&current)
            .set("Authorization", &format!("Bearer {bearer}"))
            .set("X-API-Version", "1.0.0")
            .set("User-Agent", "musecharm/0.1.0 (Windows)");
        match request.call() {
            Ok(response) => {
                let status = response.status();
                let mut body = Vec::new();
                let _ = response.into_reader().read_to_end(&mut body);
                return (Some(status), body);
            }
            Err(ureq::Error::Status(status, response)) => {
                if (300..400).contains(&status) {
                    if let Some(location) = response.header("Location") {
                        let next = resolve_redirect(&current, location);
                        if origin_of(&next) == origin_of(url) {
                            current = next;
                            continue;
                        }
                    }
                    return (Some(status), Vec::new());
                }
                let mut body = Vec::new();
                let _ = response.into_reader().read_to_end(&mut body);
                return (Some(status), body);
            }
            Err(_) => return (None, Vec::new()),
        }
    }
    (None, Vec::new())
}

fn resolve_redirect(base: &str, location: &str) -> String {
    if location.contains("://") {
        return location.to_string();
    }
    if let Some(origin) = origin_of(base) {
        if let Some(path) = location.strip_prefix('/') {
            return format!("{origin}/{path}");
        }
        // Relative to the base's directory; fetch_vms does not rely on
        // this, it only needs to not leave the origin (checked by the
        // caller, which compares origins before following).
        return format!("{origin}/{location}");
    }
    location.to_string()
}

/// `fetch_vms` (`muse_api.fetch_vms_with_status`): the leased VMs for
/// the device access token, plus the HTTP status when one arrived.
pub fn fetch_vms(access_token: &str) -> (Vec<VmInfo>, Option<u16>) {
    let (status, body) = get_with_bearer(&format!("{API_BASE}{FETCH_PATH}"), access_token);
    if status != Some(200) {
        return (Vec::new(), status);
    }
    let Ok(data) = serde_json::from_slice::<Value>(&body) else {
        return (Vec::new(), status);
    };
    (musecharm_session::live::parse_fetch_vms(&data), status)
}

/// Rotates the device token pair (`muse_api.refresh_device_token`).
/// Returns the new pair, or the HTTP status that ended the attempt
/// (401 = the pairing is gone).
pub fn refresh_device_token(
    refresh_token: &str,
    device_id: &str,
    sdk_token: Option<&str>,
) -> Result<(String, String), Option<u16>> {
    let agent = agent();
    let body = musecharm_session::live::refresh_body(device_id, sdk_token);
    let request = agent
        .post(&format!("{API_BASE}{REFRESH_PATH}"))
        .set(
            "Authorization",
            &musecharm_session::live::refresh_auth_header(refresh_token),
        )
        .set("Content-Type", "application/json")
        .set("User-Agent", "musecharm/0.1.0 (Windows)");
    match request.send_json(body) {
        Ok(response) => {
            let mut text = Vec::new();
            let _ = response.into_reader().read_to_end(&mut text);
            let data: Value = serde_json::from_slice(&text).map_err(|_| None)?;
            musecharm_session::live::parse_refresh_response(&data).ok_or(None)
        }
        Err(ureq::Error::Status(status, _)) => Err(Some(status)),
        Err(_) => Err(None),
    }
}
