// The reserved frames are generated as in quiche
// (https://github.com/google/quiche), revision
// 2c4a124642f095f995cd2e9e2fe10decc08df662:
// quiche/quic/core/http/http_encoder.cc.
//
// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in licenses/quiche-LICENSE at the root of this repository.
//
// and as in neqo (https://github.com/mozilla/neqo), v0.30.1, commit
// e2a2a7459b8b51778b50209251a61fc5ca020893: neqo-http3/src/frames/hframe.rs.
//
// Copyright (c) 2019 Mozilla Foundation.
// Licensed under the Apache License, Version 2.0 <licenses/neqo-LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <licenses/neqo-LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option; used here under the MIT license.

//! Wire encoding shared by the fingerprint encoders: QUIC varints, QPACK
//! prefixed integers and string literals, and the control stream frames
//! (SETTINGS, reserved "GREASE" frames, PRIORITY_UPDATE).

use crate::qpack::prefix_int;
use crate::qpack::prefix_string::{HpackStringDecode, HpackStringEncode};

use super::{GreaseFrame, GreaseId, GreasePosition, GreaseSetting, GreaseValue, Huffman};

/// HTTP/3 frame type of HEADERS.
pub(crate) const FRAME_HEADERS: u64 = 0x01;
/// HTTP/3 frame type of SETTINGS.
const FRAME_SETTINGS: u64 = 0x04;
/// HTTP/3 frame type of PRIORITY_UPDATE for a request stream (RFC 9218).
pub(crate) const FRAME_PRIORITY_UPDATE_REQUEST: u64 = 0xF0700;
/// Unidirectional stream types (RFC 9114 section 6.2, RFC 9204 section 4.2).
pub(crate) const STREAM_TYPE_CONTROL: u64 = 0x00;
pub(crate) const STREAM_TYPE_ENCODER: u64 = 0x02;
pub(crate) const STREAM_TYPE_DECODER: u64 = 0x03;

/// Number of bytes of the minimal QUIC varint encoding of `v`.
pub(crate) fn varint_len(v: u64) -> usize {
    match v {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Appends the minimal QUIC varint encoding of `v` (RFC 9000 section 16).
///
/// # Panics
///
/// If `v` does not fit into 62 bits.
pub(crate) fn put_varint(out: &mut Vec<u8>, v: u64) {
    assert!(v < 1 << 62, "varint out of range");
    match varint_len(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((0b01 << 14) | v as u16).to_be_bytes()),
        4 => out.extend_from_slice(&((0b10 << 30) | v as u32).to_be_bytes()),
        _ => out.extend_from_slice(&((0b11 << 62) | v).to_be_bytes()),
    }
}

/// Appends a QPACK prefixed integer: `flags` occupy the bits above the
/// `size`-bit prefix of the first byte (RFC 7541 section 5.1).
pub(crate) fn put_int(out: &mut Vec<u8>, size: u8, flags: u8, value: u64) {
    prefix_int::encode(size, flags, value, out);
}

/// The Huffman code of `s` (RFC 7541 appendix B).
pub(crate) fn huffman(s: &[u8]) -> Vec<u8> {
    s.to_vec()
        .hpack_encode()
        .expect("every byte has a Huffman code")
}

/// Appends a QPACK string literal. The H bit sits directly above the
/// `size`-bit length prefix; `flags` are the bits above it.
pub(crate) fn put_string(out: &mut Vec<u8>, size: u8, flags: u8, s: &[u8], policy: Huffman) {
    let encoded = match policy {
        Huffman::Always => Some(huffman(s)),
        // quiche: Huffman only when the code is strictly shorter.
        Huffman::IfShorter => Some(huffman(s)).filter(|h| h.len() < s.len()),
    };
    match encoded {
        Some(h) => {
            put_int(out, size, (flags << 1) | 1, h.len() as u64);
            out.extend_from_slice(&h);
        }
        None => {
            put_int(out, size, flags << 1, s.len() as u64);
            out.extend_from_slice(s);
        }
    }
}

/// Reads a QPACK string literal whose H bit sits directly above a
/// `size`-bit length prefix. Returns `None` when `buf` is too short.
pub(crate) fn get_string(buf: &mut &[u8], size: u8) -> Result<Option<Vec<u8>>, WireError> {
    let Some((flags, len)) = get_int(buf, size)? else {
        return Ok(None);
    };
    let len = usize::try_from(len).map_err(|_| WireError)?;
    if buf.len() < len {
        return Ok(None);
    }
    let (raw, rest) = buf.split_at(len);
    *buf = rest;
    if flags & 1 == 0 {
        return Ok(Some(raw.to_vec()));
    }
    raw.to_vec()
        .hpack_decode()
        .collect::<Result<Vec<u8>, _>>()
        .map(Some)
        .map_err(|_| WireError)
}

/// Reads a QPACK prefixed integer; returns the flag bits and the value, or
/// `None` when `buf` ends inside the integer.
pub(crate) fn get_int(buf: &mut &[u8], size: u8) -> Result<Option<(u8, u64)>, WireError> {
    let mut cursor = std::io::Cursor::new(*buf);
    match prefix_int::decode(size, &mut cursor) {
        Ok(v) => {
            *buf = &buf[cursor.position() as usize..];
            Ok(Some(v))
        }
        Err(prefix_int::Error::UnexpectedEnd) => Ok(None),
        Err(prefix_int::Error::Overflow) => Err(WireError),
    }
}

/// A malformed QPACK instruction or representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireError;

/// Random numbers for GREASE values: seeded for reproducible output, from
/// the thread's generator otherwise.
#[derive(Debug)]
pub(crate) struct Rng(fastrand::Rng);

impl Rng {
    pub(crate) fn new(seed: Option<u64>) -> Self {
        Self(seed.map_or_else(fastrand::Rng::new, fastrand::Rng::with_seed))
    }

    pub(crate) fn u32(&mut self) -> u32 {
        self.0.u32(..)
    }

    pub(crate) fn u64(&mut self) -> u64 {
        self.0.u64(..)
    }

    pub(crate) fn fill(&mut self, buf: &mut [u8]) {
        self.0.fill(buf);
    }
}

/// The `n`th reserved setting identifier or frame type, `0x1f * n + 0x21`
/// (RFC 9114 sections 7.2.4.1 and 7.2.8).
fn reserved(n: u64) -> u64 {
    0x1f * n + 0x21
}

impl GreaseId {
    fn generate(&self, rng: &mut Rng) -> u64 {
        match *self {
            // quiche: `0x1fULL * static_cast<uint64_t>(uint32) + 0x21ULL`
            GreaseId::RandomU32 => reserved(u64::from(rng.u32())),
            GreaseId::Fixed(id) => id,
        }
    }
}

impl GreaseValue {
    fn generate(&self, rng: &mut Rng) -> u64 {
        match *self {
            GreaseValue::RandomU32 => u64::from(rng.u32()),
            GreaseValue::Fixed(v) => v,
        }
    }
}

/// The SETTINGS frame for `settings` (wire order) plus an optional GREASE
/// setting. Values use the minimal varint encoding, as every browser does.
pub(crate) fn settings_frame(
    settings: &[(u64, u64)],
    grease: Option<&GreaseSetting>,
    rng: &mut Rng,
) -> Vec<u8> {
    let mut entries = settings.to_vec();
    if let Some(grease) = grease {
        // quiche draws the identifier first, then the value.
        let entry = (grease.id.generate(rng), grease.value.generate(rng));
        match grease.position {
            // quiche serializes its settings map sorted by identifier.
            GreasePosition::SortedById => {
                entries.push(entry);
                entries.sort_unstable();
            }
        }
    }

    let mut payload = Vec::new();
    for (id, value) in entries {
        put_varint(&mut payload, id);
        put_varint(&mut payload, value);
    }
    let mut frame = Vec::with_capacity(payload.len() + 3);
    put_varint(&mut frame, FRAME_SETTINGS);
    put_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    frame
}

/// A reserved frame (RFC 9114 section 7.2.8) as the configured browser
/// generates it.
pub(crate) fn grease_frame(kind: &GreaseFrame, rng: &mut Rng) -> Vec<u8> {
    let (frame_type, payload) = match kind {
        GreaseFrame::Chromium => {
            // quiche HttpEncoder::SerializeGreasingFrame: one random u32
            // yields the type and the payload length (0..=3).
            let r = rng.u32();
            let mut payload = vec![0; (r % 4) as usize];
            rng.fill(&mut payload);
            (reserved(u64::from(r)), payload)
        }
        GreaseFrame::Neqo => {
            // neqo HFrame::Grease: the type from one random u64, then
            // `r[1..1 + (r[0] & 7)]` of eight more random bytes.
            let frame_type = reserved(rng.u64() >> 7);
            let mut r = [0; 8];
            rng.fill(&mut r);
            let len = usize::from(r[0] & 0x7);
            (frame_type, r[1..1 + len].to_vec())
        }
        GreaseFrame::Fixed {
            frame_type,
            payload,
        } => (*frame_type, payload.clone()),
    };
    let mut frame = Vec::with_capacity(payload.len() + 9);
    put_varint(&mut frame, frame_type);
    put_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    frame
}

/// A PRIORITY_UPDATE frame for request stream `stream_id` (RFC 9218
/// section 7.1).
pub(crate) fn priority_update_frame(stream_id: u64, priority_field_value: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(priority_field_value.len() + 10);
    put_varint(&mut frame, FRAME_PRIORITY_UPDATE_REQUEST);
    put_varint(
        &mut frame,
        (varint_len(stream_id) + priority_field_value.len()) as u64,
    );
    put_varint(&mut frame, stream_id);
    frame.extend_from_slice(priority_field_value);
    frame
}

/// Appends a field section that uses the static table only: exact matches are
/// indexed, name matches become literals with a name reference, everything
/// else a literal with a literal name (the representations h3's stateless
/// encoder picks).
pub(crate) fn static_section(out: &mut Vec<u8>, lines: &[(&[u8], &[u8])], policy: Huffman) {
    // Required Insert Count 0, Delta Base 0.
    out.extend_from_slice(&[0, 0]);
    for (name, value) in lines {
        match super::static_find(name, value) {
            Some(m) if m.value_matches => put_int(out, 6, 0b11, m.index),
            Some(m) => {
                put_int(out, 4, 0b0101, m.index);
                put_string(out, 7, 0, value, policy);
            }
            None => {
                put_string(out, 3, 0b0010, name, policy);
                put_string(out, 7, 0, value, policy);
            }
        }
    }
}

/// A GOAWAY frame (RFC 9114 section 7.2.6).
pub(crate) fn goaway_frame(id: u64) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10);
    put_varint(&mut frame, 0x07);
    put_varint(&mut frame, varint_len(id) as u64);
    put_varint(&mut frame, id);
    frame
}
