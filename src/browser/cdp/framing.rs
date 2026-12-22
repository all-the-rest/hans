//! RFC 6455 WebSocket framing and handshake primitives.

use base64::Engine;

pub(super) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Encode one RFC 6455 frame. Client frames MUST be masked; server frames in
/// tests are unmasked (`mask: None`). Rejects reserved opcodes and oversized
/// payloads so hostile lengths cannot allocate unbounded memory.
pub fn encode_ws_frame(frame: &WsFrame, mask: Option<[u8; 4]>) -> Result<Vec<u8>, String> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err("WebSocket frame too large".to_string());
    }
    if !matches!(frame.opcode, 0x0..=0x2 | 0x8..=0xA) {
        return Err("invalid WebSocket opcode".to_string());
    }
    let mut out = Vec::with_capacity(frame.payload.len() + 14);
    out.push(if frame.fin { 0x80 } else { 0x00 } | (frame.opcode & 0x0f));
    let masked = mask.is_some();
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let len = frame.payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(key) = mask {
        out.extend_from_slice(&key);
        out.extend(
            frame
                .payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(&frame.payload);
    }
    Ok(out)
}

/// Parse one frame from `data`. Returns `Ok(None)` when more bytes are needed.
/// `require_unmasked` enforces the RFC 6455 server->client direction; when
/// false, masked client frames are unmasked as well (used by tests/PBT).
pub fn parse_ws_frame(
    data: &[u8],
    require_unmasked: bool,
) -> Result<Option<(WsFrame, usize)>, String> {
    if data.len() < 2 {
        return Ok(None);
    }
    let first = data[0];
    let second = data[1];
    if first & 0x70 != 0 {
        return Err("WebSocket RSV bits must be zero".to_string());
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    if !matches!(opcode, 0x0..=0x2 | 0x8..=0xA) {
        return Err("invalid WebSocket opcode".to_string());
    }
    let masked = second & 0x80 != 0;
    if require_unmasked && masked {
        return Err("server WebSocket frames must not be masked".to_string());
    }
    if !fin && matches!(opcode, 0x8..=0xA) {
        return Err("control frames must not be fragmented".to_string());
    }
    let short_len = second & 0x7f;
    let (len, mut offset) = match short_len {
        0..=125 => (short_len as usize, 2usize),
        126 => {
            if data.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([data[2], data[3]]) as usize;
            if len < 126 {
                return Err("non-minimal WebSocket length encoding".to_string());
            }
            (len, 4usize)
        }
        128..=u8::MAX => {
            return Err("invalid WebSocket length encoding".to_string());
        }
        127 => {
            if data.len() < 10 {
                return Ok(None);
            }
            let value = u64::from_be_bytes([
                data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
            ]);
            if value < 65536 {
                return Err("non-minimal WebSocket length encoding".to_string());
            }
            let len = usize::try_from(value)
                .map_err(|_| "WebSocket frame length overflow".to_string())?;
            (len, 10usize)
        }
    };
    if len > MAX_FRAME_BYTES {
        return Err("WebSocket frame too large".to_string());
    }
    if matches!(opcode, 0x8..=0xA) && (!fin || len > 125) {
        return Err("invalid WebSocket control frame".to_string());
    }
    let mask_key = if masked {
        if data.len() < offset + 4 {
            return Ok(None);
        }
        let key = [
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ];
        offset += 4;
        Some(key)
    } else {
        None
    };
    let total = offset
        .checked_add(len)
        .ok_or_else(|| "WebSocket frame length overflow".to_string())?;
    if data.len() < total {
        return Ok(None);
    }
    let mut payload = data[offset..total].to_vec();
    if let Some(key) = mask_key {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[index % 4];
        }
    }
    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        total,
    )))
}

/// NUL-delimited JSON framing of Chromium's `--remote-debugging-pipe`
/// transport. Returns `Ok(None)` while no complete message is buffered.
/// A message longer than `max_message` is rejected (and dropped from the
/// buffer) instead of being accumulated without bound; callers close the
/// connection on an error.
pub fn take_nul_message(
    buffer: &mut Vec<u8>,
    max_message: usize,
) -> Result<Option<Vec<u8>>, String> {
    let Some(end) = buffer.iter().position(|byte| *byte == 0) else {
        if buffer.len() > max_message {
            buffer.clear();
            return Err("browser CDP message too large".to_string());
        }
        return Ok(None);
    };
    if end > max_message {
        buffer.drain(..=end);
        return Err("browser CDP message too large".to_string());
    }
    let mut message: Vec<u8> = buffer.drain(..=end).collect();
    message.pop();
    Ok(Some(message))
}

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while !(data.len() + 8).is_multiple_of(64) {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[index] = u32::from_be_bytes(*word);
        }
        for index in 16..80 {
            w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (index, word) in w.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in h.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn websocket_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha1(&input))
}

pub(super) fn random_mask() -> Result<[u8; 4], String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| "no entropy for WebSocket mask".to_string())?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "framing_tests.rs"]
mod tests;
