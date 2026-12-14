//! Service envelope protobuf, ported from the SDK's
//! `linux/src/musegadget/noise/envelope.py`.
//!
//! A Noise transport payload is a `ServiceRequest` (device to VM) or
//! `ServiceResponse` (VM to device) wrapping a `ServiceFrame`:
//! request / response / body_chunk / reset on a stream id.

use crate::proto::*;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ServiceType {
    Daemon = 0,
    Sentinel = 1,
    Vault = 2,
    Authd = 3,
    /// The VM's Gadget API, the surface meant for device credentials.
    Gadget = 6,
}

impl ServiceType {
    pub fn from_i32(value: i32) -> Result<Self> {
        match value {
            0 => Ok(Self::Daemon),
            1 => Ok(Self::Sentinel),
            2 => Ok(Self::Vault),
            3 => Ok(Self::Authd),
            6 => Ok(Self::Gadget),
            _ => Err(ProtoError("unknown service type".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ResetCode {
    Unspecified = 0,
    Cancelled = 1,
    Timeout = 2,
    ProtocolError = 3,
    RefusedStream = 4,
    InternalError = 5,
    ServiceUnavailable = 6,
}

impl ResetCode {
    pub fn from_i32(value: i32) -> Result<Self> {
        match value {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Timeout),
            3 => Ok(Self::ProtocolError),
            4 => Ok(Self::RefusedStream),
            5 => Ok(Self::InternalError),
            6 => Ok(Self::ServiceUnavailable),
            _ => Err(ProtoError("unknown reset code".into())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationRequest {
    pub verb: String,
    pub path: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationResponse {
    pub status: i32,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BodyChunk {
    pub data: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reset {
    pub code: ResetCode,
    pub reason: String,
}

impl Default for ResetCode {
    fn default() -> Self {
        Self::Unspecified
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceFrameValue {
    Request(ApplicationRequest),
    Response(ApplicationResponse),
    BodyChunk(BodyChunk),
    Reset(Reset),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFrame {
    pub stream_id: i64,
    pub value: Option<ServiceFrameValue>,
}

impl ServiceFrame {
    pub fn request(stream_id: i64, request: ApplicationRequest) -> Self {
        Self { stream_id, value: Some(ServiceFrameValue::Request(request)) }
    }
    pub fn response(stream_id: i64, response: ApplicationResponse) -> Self {
        Self { stream_id, value: Some(ServiceFrameValue::Response(response)) }
    }
    pub fn body_chunk(stream_id: i64, chunk: BodyChunk) -> Self {
        Self { stream_id, value: Some(ServiceFrameValue::BodyChunk(chunk)) }
    }
    pub fn reset(stream_id: i64, reset: Reset) -> Self {
        Self { stream_id, value: Some(ServiceFrameValue::Reset(reset)) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRequest {
    pub service: ServiceType,
    pub payload: Vec<u8>,
}

impl Default for ServiceRequest {
    fn default() -> Self {
        Self { service: ServiceType::Daemon, payload: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceResponse {
    pub payload: Vec<u8>,
}

fn decode_string(raw: &[u8]) -> Result<String> {
    String::from_utf8(raw.to_vec()).map_err(|_| ProtoError("invalid utf-8 string".into()))
}

fn check_wire(wire: u32, expected: u32, what: &str) -> Result<()> {
    if wire != expected {
        return Err(ProtoError(format!("{what} wrong wire type")));
    }
    Ok(())
}

pub fn encode_header(h: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    if !h.key.is_empty() {
        out.extend_from_slice(&string_field(1, &h.key));
    }
    if !h.value.is_empty() {
        out.extend_from_slice(&string_field(2, &h.value));
    }
    out
}

pub fn decode_header(data: &[u8]) -> Result<Header> {
    let mut h = Header::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_DELIMITED, "Header.key")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                h.key = decode_string(raw)?;
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "Header.value")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                h.value = decode_string(raw)?;
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(h)
}

pub fn encode_application_request(r: &ApplicationRequest) -> Vec<u8> {
    let mut out = Vec::new();
    if !r.verb.is_empty() {
        out.extend_from_slice(&string_field(1, &r.verb));
    }
    if !r.path.is_empty() {
        out.extend_from_slice(&string_field(2, &r.path));
    }
    for h in &r.headers {
        out.extend_from_slice(&delimited_field(3, &encode_header(h)));
    }
    if !r.body.is_empty() {
        out.extend_from_slice(&bytes_field(4, &r.body));
    }
    if r.end_body {
        out.extend_from_slice(&bool_field(5, true));
    }
    out
}

pub fn decode_application_request(data: &[u8]) -> Result<ApplicationRequest> {
    let mut r = ApplicationRequest::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationRequest.verb")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.verb = decode_string(raw)?;
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationRequest.path")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.path = decode_string(raw)?;
            }
            3 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationRequest.headers")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.headers.push(decode_header(raw)?);
            }
            4 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationRequest.body")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.body = raw.to_vec();
            }
            5 => {
                check_wire(wire, WIRE_VARINT, "ApplicationRequest.end_body")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                r.end_body = raw != 0;
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_application_response(r: &ApplicationResponse) -> Vec<u8> {
    let mut out = Vec::new();
    if r.status != 0 {
        out.extend_from_slice(&int32_field(1, r.status));
    }
    for h in &r.headers {
        out.extend_from_slice(&delimited_field(2, &encode_header(h)));
    }
    if !r.body.is_empty() {
        out.extend_from_slice(&bytes_field(3, &r.body));
    }
    if r.end_body {
        out.extend_from_slice(&bool_field(4, true));
    }
    out
}

pub fn decode_application_response(data: &[u8]) -> Result<ApplicationResponse> {
    let mut r = ApplicationResponse::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_VARINT, "ApplicationResponse.status")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                r.status = decode_int32(raw)?;
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationResponse.headers")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.headers.push(decode_header(raw)?);
            }
            3 => {
                check_wire(wire, WIRE_DELIMITED, "ApplicationResponse.body")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.body = raw.to_vec();
            }
            4 => {
                check_wire(wire, WIRE_VARINT, "ApplicationResponse.end_body")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                r.end_body = raw != 0;
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_body_chunk(c: &BodyChunk) -> Vec<u8> {
    let mut out = Vec::new();
    if !c.data.is_empty() {
        out.extend_from_slice(&bytes_field(1, &c.data));
    }
    if c.end_body {
        out.extend_from_slice(&bool_field(2, true));
    }
    out
}

pub fn decode_body_chunk(data: &[u8]) -> Result<BodyChunk> {
    let mut c = BodyChunk::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_DELIMITED, "BodyChunk.data")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                c.data = raw.to_vec();
            }
            2 => {
                check_wire(wire, WIRE_VARINT, "BodyChunk.end_body")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                c.end_body = raw != 0;
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(c)
}

pub fn encode_reset(r: &Reset) -> Vec<u8> {
    let mut out = Vec::new();
    if r.code != ResetCode::Unspecified {
        out.extend_from_slice(&int32_field(1, r.code as i32));
    }
    if !r.reason.is_empty() {
        out.extend_from_slice(&string_field(2, &r.reason));
    }
    out
}

pub fn decode_reset(data: &[u8]) -> Result<Reset> {
    let mut r = Reset::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_VARINT, "Reset.code")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                r.code = ResetCode::from_i32(decode_int32(raw)?)?;
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "Reset.reason")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                r.reason = decode_string(raw)?;
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_service_frame(frame: &ServiceFrame) -> Vec<u8> {
    let mut out = Vec::new();
    if frame.stream_id != 0 {
        out.extend_from_slice(&int64_field(1, frame.stream_id));
    }
    match &frame.value {
        None => {}
        Some(ServiceFrameValue::Request(r)) => out.extend_from_slice(&delimited_field(2, &encode_application_request(r))),
        Some(ServiceFrameValue::Response(r)) => out.extend_from_slice(&delimited_field(3, &encode_application_response(r))),
        Some(ServiceFrameValue::BodyChunk(c)) => out.extend_from_slice(&delimited_field(4, &encode_body_chunk(c))),
        Some(ServiceFrameValue::Reset(r)) => out.extend_from_slice(&delimited_field(5, &encode_reset(r))),
    }
    out
}

pub fn decode_service_frame(data: &[u8]) -> Result<ServiceFrame> {
    let mut frame = ServiceFrame { stream_id: 0, value: None };
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_VARINT, "ServiceFrame.stream_id")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                frame.stream_id = decode_int64(raw);
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceFrame.request")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                frame.value = Some(ServiceFrameValue::Request(decode_application_request(raw)?));
            }
            3 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceFrame.response")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                frame.value = Some(ServiceFrameValue::Response(decode_application_response(raw)?));
            }
            4 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceFrame.body_chunk")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                frame.value = Some(ServiceFrameValue::BodyChunk(decode_body_chunk(raw)?));
            }
            5 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceFrame.reset")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                frame.value = Some(ServiceFrameValue::Reset(decode_reset(raw)?));
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(frame)
}

pub fn encode_service_request(request: &ServiceRequest) -> Vec<u8> {
    let mut out = Vec::new();
    if request.service != ServiceType::Daemon {
        out.extend_from_slice(&varint_field(1, request.service as u64));
    }
    if !request.payload.is_empty() {
        out.extend_from_slice(&bytes_field(2, &request.payload));
    }
    out
}

pub fn decode_service_request(data: &[u8]) -> Result<ServiceRequest> {
    let mut request = ServiceRequest::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_VARINT, "ServiceRequest.service")?;
                let (raw, n) = read_varint(data, off)?;
                off = n;
                request.service = ServiceType::from_i32(decode_int32(raw)?)?;
            }
            2 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceRequest.payload")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                request.payload = raw.to_vec();
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(request)
}

pub fn encode_service_response(response: &ServiceResponse) -> Vec<u8> {
    if response.payload.is_empty() {
        return Vec::new();
    }
    bytes_field(1, &response.payload)
}

pub fn decode_service_response(data: &[u8]) -> Result<ServiceResponse> {
    let mut response = ServiceResponse::default();
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                check_wire(wire, WIRE_DELIMITED, "ServiceResponse.payload")?;
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                response.payload = raw.to_vec();
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(response)
}

impl fmt::Display for ServiceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Daemon => "daemon",
            Self::Sentinel => "sentinel",
            Self::Vault => "vault",
            Self::Authd => "authd",
            Self::Gadget => "gadget",
        };
        write!(f, "{name}")
    }
}
