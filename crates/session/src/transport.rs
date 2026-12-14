//! Noise transport: encrypted HTTP-like requests over the handshake's
//! cipher states, ported from the SDK's
//! `linux/src/musegadget/noise/transport.py`.
//!
//! Outgoing: `ServiceFrame` inside a `ServiceRequest`, chunked by
//! [`crate::framing`], each chunk encrypted with the send cipher (empty AD).
//! Incoming frames decrypt with the recv cipher and reassemble into
//! `ServiceResponse` payloads holding `ServiceFrame`s.

use crate::envelope::*;
use crate::framing::{encode_noise_frames, NoiseFrameDecoder};
use crate::noise_xx::{CipherState, NoiseError, Result};
use crate::proto::ProtoError;

pub const EMPTY_AD: &[u8] = b"";

#[derive(Debug)]
pub enum TransportError {
    Noise(NoiseError),
    Proto(ProtoError),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Noise(e) => write!(f, "{e}"),
            Self::Proto(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for TransportError {}
impl From<NoiseError> for TransportError {
    fn from(e: NoiseError) -> Self {
        Self::Noise(e)
    }
}
impl From<ProtoError> for TransportError {
    fn from(e: ProtoError) -> Self {
        Self::Proto(e)
    }
}

pub type TResult<T> = std::result::Result<T, TransportError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedFrames {
    pub stream_id: i64,
    pub frames: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptedFrame {
    Response(ApplicationResponse),
    BodyChunk(BodyChunk),
    Reset(Reset),
}

pub struct NoiseTransport {
    send: CipherState,
    recv: CipherState,
    decoder: NoiseFrameDecoder,
    next_stream_id: i64,
    next_chunk_id: i64,
    dead: bool,
}

impl NoiseTransport {
    pub fn new(send: CipherState, recv: CipherState) -> Self {
        Self {
            send,
            recv,
            decoder: NoiseFrameDecoder::new(),
            next_stream_id: 1,
            next_chunk_id: 1,
            dead: false,
        }
    }

    fn assert_alive(&self) -> TResult<()> {
        if self.dead {
            return Err(NoiseError("NoiseTransport: dead after prior failure".into()).into());
        }
        Ok(())
    }

    fn run<T>(&mut self, f: impl FnOnce(&mut Self) -> TResult<T>) -> TResult<T> {
        match f(self) {
            Ok(v) => Ok(v),
            Err(e) => {
                self.dead = true;
                Err(e)
            }
        }
    }

    /// One complete request (end_body set), e.g. `POST /chat/stream`.
    pub fn encrypt_http_request(
        &mut self,
        http_method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
    ) -> TResult<EncryptedFrames> {
        self.assert_alive()?;
        self.run(|t| t.send_request(http_method, path, body, service, headers, true))
    }

    /// Open a streaming request (no end_body), e.g. `POST /api/gadget/control`.
    pub fn start_stream_request(
        &mut self,
        http_method: &str,
        path: &str,
        service: ServiceType,
        headers: &[Header],
    ) -> TResult<EncryptedFrames> {
        self.assert_alive()?;
        self.run(|t| t.send_request(http_method, path, b"", service, headers, false))
    }

    fn send_request(
        &mut self,
        http_method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
        end_body: bool,
    ) -> TResult<EncryptedFrames> {
        let stream_id = self.next_stream_id;
        self.next_stream_id += 1;
        let frame = ServiceFrame::request(
            stream_id,
            ApplicationRequest {
                verb: http_method.to_string(),
                path: path.to_string(),
                headers: headers.to_vec(),
                body: body.to_vec(),
                end_body,
            },
        );
        let frames = self.encrypt_request(service, &frame)?;
        Ok(EncryptedFrames { stream_id, frames })
    }

    pub fn encrypt_body_chunk(
        &mut self,
        stream_id: i64,
        data: &[u8],
        service: ServiceType,
        end_body: bool,
    ) -> TResult<Vec<Vec<u8>>> {
        self.assert_alive()?;
        self.run(|t| {
            let frame = ServiceFrame::body_chunk(stream_id, BodyChunk { data: data.to_vec(), end_body });
            t.encrypt_request(service, &frame)
        })
    }

    pub fn encrypt_reset(
        &mut self,
        stream_id: i64,
        service: ServiceType,
        reason: &str,
        code: ResetCode,
    ) -> TResult<Vec<Vec<u8>>> {
        self.assert_alive()?;
        self.run(|t| {
            let frame = ServiceFrame::reset(stream_id, Reset { code, reason: reason.to_string() });
            t.encrypt_request(service, &frame)
        })
    }

    fn encrypt_request(&mut self, service: ServiceType, frame: &ServiceFrame) -> TResult<Vec<Vec<u8>>> {
        let frame_bytes = encode_service_frame(frame);
        let request_bytes = encode_service_request(&ServiceRequest { service, payload: frame_bytes });
        let chunk_id = self.next_chunk_id;
        self.next_chunk_id += 1;
        let proto_frames = encode_noise_frames(&request_bytes, chunk_id)?;
        let mut out = Vec::with_capacity(proto_frames.len());
        for frame in &proto_frames {
            out.push(self.send.encrypt_with_ad(EMPTY_AD, frame)?);
        }
        Ok(out)
    }

    /// Decrypt one incoming ciphertext. `Ok(None)` while a chunked message
    /// is still incomplete. Returns (stream_id, frame).
    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> TResult<Option<(i64, DecryptedFrame)>> {
        self.assert_alive()?;
        self.run(|t| {
            let plain_frame = t.recv.decrypt_with_ad(EMPTY_AD, ciphertext)?;
            let reassembled = match t.decoder.decode(&plain_frame)? {
                None => return Ok(None),
                Some(bytes) => bytes,
            };
            let response = decode_service_response(&reassembled)?;
            if response.payload.is_empty() {
                return Err(NoiseError("empty ServiceResponse payload".into()).into());
            }
            let frame = decode_service_frame(&response.payload)?;
            let stream_id = frame.stream_id;
            match frame.value {
                Some(ServiceFrameValue::Response(r)) => Ok(Some((stream_id, DecryptedFrame::Response(r)))),
                Some(ServiceFrameValue::BodyChunk(c)) => Ok(Some((stream_id, DecryptedFrame::BodyChunk(c)))),
                Some(ServiceFrameValue::Reset(r)) => Ok(Some((stream_id, DecryptedFrame::Reset(r)))),
                Some(ServiceFrameValue::Request(_)) => {
                    Err(NoiseError("NoiseTransport: unexpected request frame from server".into()).into())
                }
                None => Ok(None),
            }
        })
    }
}

/// Decode a decrypted device-to-VM envelope (used by tests and the
/// reference responder side).
pub fn decode_request_envelope(data: &[u8]) -> TResult<ServiceFrame> {
    let request = decode_service_request(data)?;
    Ok(decode_service_frame(&request.payload)?)
}

/// Encode a VM-to-device envelope around a service frame.
pub fn encode_response_envelope(frame: &ServiceFrame) -> Vec<u8> {
    encode_service_response(&ServiceResponse { payload: encode_service_frame(frame) })
}
