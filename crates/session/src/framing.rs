//! Noise transport chunk framing, ported from the SDK's
//! `linux/src/musegadget/noise/framing.py`.
//!
//! A transport payload larger than one WebSocket message is split into
//! `NoiseTransportFrame` protobuf chunks (max 65489 payload bytes each),
//! reassembled by [`NoiseFrameDecoder`] keyed by `chunk_id`.

use crate::proto::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const MAX_CHUNK_PAYLOAD: usize = 65489;
pub const MAX_PENDING_ASSEMBLIES: usize = 16;
pub const MAX_TOTAL_CHUNKS: u32 = 256;
pub const MAX_ASSEMBLY_BYTES: usize = 16 * 1024 * 1024;
pub const ASSEMBLY_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoiseTransportFrame {
    pub chunk_id: i64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub payload: Vec<u8>,
}

pub fn encode_noise_frame(frame: &NoiseTransportFrame) -> Vec<u8> {
    let mut out = Vec::new();
    if frame.chunk_id != 0 {
        out.extend_from_slice(&int64_field(1, frame.chunk_id));
    }
    if frame.chunk_index != 0 {
        out.extend_from_slice(&uint32_field(2, frame.chunk_index));
    }
    if frame.total_chunks != 0 {
        out.extend_from_slice(&uint32_field(3, frame.total_chunks));
    }
    if !frame.payload.is_empty() {
        out.extend_from_slice(&bytes_field(4, &frame.payload));
    }
    out
}

pub fn decode_noise_frame(data: &[u8]) -> Result<NoiseTransportFrame> {
    let mut frame = NoiseTransportFrame { total_chunks: 1, ..Default::default() };
    let mut off = 0;
    while off < data.len() {
        let (field, wire, next) = read_key(data, off)?;
        off = next;
        match field {
            1 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError("NoiseTransportFrame.chunk_id wrong wire type".into()));
                }
                let (raw, n) = read_varint(data, off)?;
                off = n;
                frame.chunk_id = decode_int64(raw);
            }
            2 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError("NoiseTransportFrame.chunk_index wrong wire type".into()));
                }
                let (raw, n) = read_varint(data, off)?;
                off = n;
                frame.chunk_index = decode_uint32(raw)?;
            }
            3 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError("NoiseTransportFrame.total_chunks wrong wire type".into()));
                }
                let (raw, n) = read_varint(data, off)?;
                off = n;
                frame.total_chunks = decode_uint32(raw)?;
            }
            4 => {
                if wire != WIRE_DELIMITED {
                    return Err(ProtoError("NoiseTransportFrame.payload wrong wire type".into()));
                }
                let (raw, n) = read_delimited(data, off)?;
                off = n;
                frame.payload = raw.to_vec();
            }
            _ => off = skip_field(data, off, wire)?,
        }
    }
    Ok(frame)
}

/// Split `data` into encoded frames sharing `chunk_id`, as the reference does.
pub fn encode_noise_frames(data: &[u8], chunk_id: i64) -> Result<Vec<Vec<u8>>> {
    let total_chunks = if data.is_empty() {
        1
    } else {
        (data.len() + MAX_CHUNK_PAYLOAD - 1) / MAX_CHUNK_PAYLOAD
    };
    if total_chunks > MAX_TOTAL_CHUNKS as usize {
        return Err(ProtoError(format!(
            "payload too large for noise framing ({} bytes, {total_chunks} chunks)",
            data.len()
        )));
    }
    if data.is_empty() {
        return Ok(vec![encode_noise_frame(&NoiseTransportFrame {
            chunk_id,
            chunk_index: 0,
            total_chunks: 1,
            payload: Vec::new(),
        })]);
    }
    let mut frames = Vec::with_capacity(total_chunks);
    for index in 0..total_chunks {
        let start = index * MAX_CHUNK_PAYLOAD;
        let end = ((index + 1) * MAX_CHUNK_PAYLOAD).min(data.len());
        frames.push(encode_noise_frame(&NoiseTransportFrame {
            chunk_id,
            chunk_index: index as u32,
            total_chunks: total_chunks as u32,
            payload: data[start..end].to_vec(),
        }));
    }
    Ok(frames)
}

struct Assembly {
    chunks: HashMap<u32, Vec<u8>>,
    total: u32,
    total_bytes: usize,
    created_at: Instant,
}

/// Reassembles chunked transport payloads. Like the reference, the decoder
/// poisons itself after a failure: a framing error means the stream is dead.
pub struct NoiseFrameDecoder {
    pending: HashMap<i64, Assembly>,
    poisoned: bool,
}

impl Default for NoiseFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseFrameDecoder {
    pub fn new() -> Self {
        Self { pending: HashMap::new(), poisoned: false }
    }

    /// Feed one encoded frame. `Ok(None)` while an assembly is incomplete.
    pub fn decode(&mut self, frame_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.poisoned {
            return Err(ProtoError("NoiseFrameDecoder: poisoned after prior failure".into()));
        }
        match self.decode_inner(frame_bytes) {
            Ok(value) => Ok(value),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    fn decode_inner(&mut self, frame_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let frame = decode_noise_frame(frame_bytes)?;
        if frame.total_chunks < 1 || frame.total_chunks > MAX_TOTAL_CHUNKS {
            return Err(ProtoError(format!("invalid totalChunks: {}", frame.total_chunks)));
        }
        if frame.chunk_index >= frame.total_chunks {
            return Err(ProtoError(format!(
                "chunkIndex {} out of range [0, {})",
                frame.chunk_index, frame.total_chunks
            )));
        }
        if frame.payload.len() > MAX_CHUNK_PAYLOAD {
            return Err(ProtoError(format!(
                "payload too large for noise frame ({} bytes)",
                frame.payload.len()
            )));
        }
        self.evict_expired();

        if !self.pending.contains_key(&frame.chunk_id) {
            if self.pending.len() >= MAX_PENDING_ASSEMBLIES {
                return Err(ProtoError("too many pending noise frame assemblies".into()));
            }
            self.pending.insert(
                frame.chunk_id,
                Assembly { chunks: HashMap::new(), total: frame.total_chunks, total_bytes: 0, created_at: Instant::now() },
            );
        }
        let assembly = self.pending.get_mut(&frame.chunk_id).unwrap();
        if assembly.total != frame.total_chunks {
            let expected = assembly.total;
            self.pending.remove(&frame.chunk_id);
            return Err(ProtoError(format!(
                "inconsistent totalChunks for chunkId: expected {expected}, got {}",
                frame.total_chunks
            )));
        }
        if assembly.chunks.contains_key(&frame.chunk_index) {
            let index = frame.chunk_index;
            self.pending.remove(&frame.chunk_id);
            return Err(ProtoError(format!("duplicate chunkIndex {index}")));
        }
        assembly.total_bytes += frame.payload.len();
        if assembly.total_bytes > MAX_ASSEMBLY_BYTES {
            self.pending.remove(&frame.chunk_id);
            return Err(ProtoError("assembly exceeded byte budget".into()));
        }
        assembly.chunks.insert(frame.chunk_index, frame.payload);
        if (assembly.chunks.len() as u32) < assembly.total {
            return Ok(None);
        }
        let assembly = self.pending.remove(&frame.chunk_id).unwrap();
        let mut out = Vec::with_capacity(assembly.total_bytes);
        for i in 0..assembly.total {
            out.extend_from_slice(&assembly.chunks[&i]);
        }
        Ok(Some(out))
    }

    fn evict_expired(&mut self) {
        let now = Instant::now();
        self.pending.retain(|_, a| now.duration_since(a.created_at) <= ASSEMBLY_TTL);
    }
}
