//! Chunked BLE framing, port of linux/src/musegadget/ble_framing.py.
//! Frame: 0xFE, chunk index, total chunks, payload fragment. A packet not
//! starting with 0xFE is a complete unchunked message.
//!
//! Proven first in the DeskNasBox pairing spike and moved here unchanged.

pub const CHUNK_MAGIC: u8 = 0xFE;
pub const HEADER_BYTES: usize = 3;
pub const MAX_PACKET_BYTES: usize = 160;
pub const MAX_MESSAGE_BYTES: usize = 8192;

pub fn encode_chunks(data: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let notify_max = if mtu > 3 { (mtu - 3).min(MAX_PACKET_BYTES) } else { 20 };
    let usable = notify_max - HEADER_BYTES;
    let mut fragments: Vec<&[u8]> = data.chunks(usable).collect();
    if fragments.is_empty() {
        fragments.push(b"");
    }
    let total = fragments.len() as u8;
    fragments
        .iter()
        .enumerate()
        .map(|(i, frag)| {
            let mut packet = vec![CHUNK_MAGIC, i as u8, total];
            packet.extend_from_slice(frag);
            packet
        })
        .collect()
}

#[derive(Default)]
pub struct ChunkAssembler {
    buf: Vec<u8>,
    total: u8,
    next: u8,
}

impl ChunkAssembler {
    pub fn reset(&mut self) {
        self.buf.clear();
        self.total = 0;
        self.next = 0;
    }

    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < HEADER_BYTES || packet[0] != CHUNK_MAGIC {
            return Some(packet.to_vec());
        }
        let (index, total) = (packet[1], packet[2]);
        let fragment = &packet[HEADER_BYTES..];
        if total == 0 {
            self.reset();
            return None;
        }
        if index == 0 || total != self.total {
            self.reset();
            self.total = total;
        }
        if index != self.next || index >= self.total {
            self.reset();
            return None;
        }
        if self.buf.len() + fragment.len() > MAX_MESSAGE_BYTES {
            self.reset();
            return None;
        }
        self.buf.extend_from_slice(fragment);
        self.next = index + 1;
        if self.next < self.total {
            return None;
        }
        let message = std::mem::take(&mut self.buf);
        self.reset();
        Some(message)
    }
}
