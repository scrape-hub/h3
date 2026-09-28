// Parts of this file are ported from quiche (https://github.com/google/quiche),
// revision 2c4a124642f095f995cd2e9e2fe10decc08df662:
// quiche/quic/core/qpack/qpack_decoder.cc and qpack_required_insert_count.cc.
//
// Copyright (c) 2018 and 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in licenses/quiche-LICENSE at the root of this repository.
//
// Other parts are ported from neqo (https://github.com/mozilla/neqo), v0.30.1,
// commit e2a2a7459b8b51778b50209251a61fc5ca020893: neqo-qpack/src/decoder.rs.
//
// Copyright (c) 2019 Mozilla Foundation.
// Licensed under the Apache License, Version 2.0 <licenses/neqo-LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <licenses/neqo-LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option; used here under the MIT license.

//! A QPACK decoder with a dynamic table (RFC 9204) and the decoder-stream
//! behaviour of quiche (`QpackDecoder`) or neqo (`neqo_qpack::Decoder`).

use std::collections::{HashMap, VecDeque};

use super::wire::{get_int, get_string, put_int, WireError};
use super::QpackDecoder as Policy;
use crate::qpack::static_::StaticTable;

/// RFC 9204 section 3.2.1.
const ENTRY_OVERHEAD: u64 = 32;

/// Why a field section or encoder instruction could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecoderError {
    /// QPACK_ENCODER_STREAM_ERROR
    EncoderStream(&'static str),
    /// QPACK_DECOMPRESSION_FAILED
    Decompression(&'static str),
}

impl From<WireError> for DecoderError {
    fn from(_: WireError) -> Self {
        DecoderError::Decompression("malformed representation")
    }
}

/// The outcome of decoding a field section.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decoded {
    /// The section references entries not yet received; decode it again
    /// once the insert count reaches the value.
    Blocked(u64),
    /// The decoded fields.
    Fields(Vec<(Vec<u8>, Vec<u8>)>),
}

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct Decoder {
    policy: Policy,
    /// The advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    maximum_capacity: u64,
    max_entries: u64,
    /// The advertised `SETTINGS_QPACK_BLOCKED_STREAMS`.
    maximum_blocked_streams: u64,
    /// Oldest entry first.
    entries: VecDeque<Entry>,
    dropped: u64,
    size: u64,
    capacity: u64,
    /// quiche `known_received_count_`, neqo `acked_inserts`.
    known_received_count: u64,
    /// Streams waiting for inserts and the insert count they need.
    blocked: HashMap<u64, u64>,
    /// Unparsed encoder-stream bytes: the start of an instruction.
    pending_input: Vec<u8>,
    /// The number of bytes `pending_input` needs before its instruction
    /// can be parsed (a lower bound while its length is not known).
    pending_needed: usize,
    /// Instructions for the decoder stream, not yet written.
    out: Vec<u8>,
}

impl Decoder {
    pub(crate) fn new(policy: Policy, maximum_capacity: u64, maximum_blocked_streams: u64) -> Self {
        Self {
            policy,
            maximum_capacity,
            max_entries: maximum_capacity / 32,
            maximum_blocked_streams,
            entries: VecDeque::new(),
            dropped: 0,
            size: 0,
            capacity: 0,
            known_received_count: 0,
            blocked: HashMap::new(),
            pending_input: Vec::new(),
            pending_needed: 0,
            out: Vec::new(),
        }
    }

    pub(crate) fn inserted_count(&self) -> u64 {
        self.dropped + self.entries.len() as u64
    }

    /// Takes the instructions for the decoder stream. neqo computes its
    /// Insert Count Increment at this point, after the acknowledgments.
    pub(crate) fn take_instructions(&mut self) -> Vec<u8> {
        if self.policy == Policy::Neqo {
            let increment = self.inserted_count() - self.known_received_count;
            if increment > 0 {
                put_int(&mut self.out, 6, 0b00, increment);
                self.known_received_count = self.inserted_count();
            }
        }
        std::mem::take(&mut self.out)
    }

    /// Whether [`Self::take_instructions`] would return anything.
    pub(crate) fn has_instructions(&self) -> bool {
        !self.out.is_empty()
            || (self.policy == Policy::Neqo && self.inserted_count() > self.known_received_count)
    }

    /// Streams whose required insert count has been reached.
    pub(crate) fn take_unblocked(&mut self) -> Vec<u64> {
        let inserted = self.inserted_count();
        let ready: Vec<u64> = self
            .blocked
            .iter()
            .filter(|(_, ric)| **ric <= inserted)
            .map(|(id, _)| *id)
            .collect();
        for id in &ready {
            self.blocked.remove(id);
        }
        ready
    }

    fn lookup(&self, absolute: u64) -> Option<&Entry> {
        absolute
            .checked_sub(self.dropped)
            .and_then(|i| self.entries.get(i as usize))
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<(), DecoderError> {
        let size = (name.len() + value.len()) as u64 + ENTRY_OVERHEAD;
        if size > self.capacity {
            return Err(DecoderError::EncoderStream(
                "entry does not fit the dynamic table",
            ));
        }
        self.evict_to(self.capacity - size);
        self.size += size;
        self.entries.push_back(Entry { name, value });
        Ok(())
    }

    fn evict_to(&mut self, capacity: u64) {
        while self.size > capacity {
            let entry = self.entries.pop_front().expect("size counts entries");
            self.size -= (entry.name.len() + entry.value.len()) as u64 + ENTRY_OVERHEAD;
            self.dropped += 1;
        }
    }

    /// The size of the largest encoder instruction the peer can validly
    /// send: an entry fills at most the advertised capacity, Huffman coding
    /// makes a string at most four times longer, plus the prefixes.
    fn max_instruction_size(&self) -> usize {
        usize::try_from(self.maximum_capacity.saturating_mul(4).saturating_add(16))
            .unwrap_or(usize::MAX)
    }

    /// Processes bytes of the peer's encoder stream (after its type).
    ///
    /// An instruction is parsed once all of its bytes are there; until then
    /// they are only collected. An instruction larger than
    /// [`Self::max_instruction_size`] is an error, so a peer cannot make the
    /// client buffer without limit.
    pub(crate) fn on_encoder_stream_data(&mut self, data: &[u8]) -> Result<(), DecoderError> {
        self.pending_input.extend_from_slice(data);
        if self.pending_input.len() < self.pending_needed {
            return Ok(());
        }
        let input = std::mem::take(&mut self.pending_input);
        let mut consumed = 0;
        let result = loop {
            let buf = &input[consumed..];
            if buf.is_empty() {
                break Ok(0);
            }
            match instruction_len(buf) {
                Ok(Ok(len)) => {
                    let mut instruction = &buf[..len];
                    match self.parse_instruction(&mut instruction) {
                        Ok(true) if instruction.is_empty() => consumed += len,
                        Ok(_) => break Err(malformed()),
                        Err(error) => break Err(error),
                    }
                }
                Ok(Err(needed)) => break Ok(needed),
                Err(error) => break Err(error),
            }
        };
        let needed = result?;
        if needed > self.max_instruction_size() {
            return Err(DecoderError::EncoderStream(
                "encoder instruction larger than the dynamic table allows",
            ));
        }
        self.pending_input = input;
        self.pending_input.drain(..consumed);
        self.pending_needed = needed;
        Ok(())
    }

    /// Parses and applies one encoder instruction; `false` when `buf` ends
    /// inside it.
    fn parse_instruction(&mut self, buf: &mut &[u8]) -> Result<bool, DecoderError> {
        let Some(&first) = buf.first() else {
            return Ok(false);
        };
        let malformed = |_| DecoderError::EncoderStream("malformed encoder instruction");
        if first & 0x80 != 0 {
            // Insert With Name Reference
            let Some((flags, index)) = get_int(buf, 6).map_err(malformed)? else {
                return Ok(false);
            };
            let Some(value) = get_string(buf, 7).map_err(malformed)? else {
                return Ok(false);
            };
            let name = if flags & 0b01 != 0 {
                StaticTable::get(index as usize)
                    .map_err(|_| DecoderError::EncoderStream("invalid static table entry"))?
                    .name
                    .to_vec()
            } else {
                let absolute = self
                    .inserted_count()
                    .checked_sub(index + 1)
                    .ok_or(DecoderError::EncoderStream("invalid relative index"))?;
                self.lookup(absolute)
                    .ok_or(DecoderError::EncoderStream("dynamic table entry not found"))?
                    .name
                    .clone()
            };
            self.insert(name, value)?;
        } else if first & 0x40 != 0 {
            // Insert With Literal Name
            let Some(name) = get_string(buf, 5).map_err(malformed)? else {
                return Ok(false);
            };
            let Some(value) = get_string(buf, 7).map_err(malformed)? else {
                return Ok(false);
            };
            self.insert(name, value)?;
        } else if first & 0x20 != 0 {
            // Set Dynamic Table Capacity
            let Some((_, capacity)) = get_int(buf, 5).map_err(malformed)? else {
                return Ok(false);
            };
            if capacity > self.maximum_capacity {
                return Err(DecoderError::EncoderStream(
                    "capacity exceeds the advertised maximum",
                ));
            }
            self.capacity = capacity;
            self.evict_to(capacity);
        } else {
            // Duplicate
            let Some((_, index)) = get_int(buf, 5).map_err(malformed)? else {
                return Ok(false);
            };
            let absolute = self
                .inserted_count()
                .checked_sub(index + 1)
                .ok_or(DecoderError::EncoderStream("invalid relative index"))?;
            let entry = self
                .lookup(absolute)
                .ok_or(DecoderError::EncoderStream("dynamic table entry not found"))?;
            let (name, value) = (entry.name.clone(), entry.value.clone());
            self.insert(name, value)?;
        }
        Ok(true)
    }

    /// Decodes the field section of a HEADERS frame on `stream_id`.
    pub(crate) fn decode(
        &mut self,
        stream_id: u64,
        section: &[u8],
    ) -> Result<Decoded, DecoderError> {
        let mut buf = section;
        let (_, encoded_ric) = get_int(&mut buf, 8)?.ok_or(DecoderError::Decompression(
            "truncated field section prefix",
        ))?;
        let (sign, delta_base) = get_int(&mut buf, 7)?.ok_or(DecoderError::Decompression(
            "truncated field section prefix",
        ))?;
        let required_insert_count = self.decode_required_insert_count(encoded_ric)?;
        let base = if required_insert_count == 0 {
            // RFC 9204 section 4.5.1.2: without references the base is not
            // used; any delta is valid.
            0
        } else if sign == 0 {
            required_insert_count
                .checked_add(delta_base)
                .ok_or(DecoderError::Decompression("invalid base"))?
        } else {
            required_insert_count
                .checked_sub(delta_base + 1)
                .ok_or(DecoderError::Decompression("invalid base"))?
        };

        if required_insert_count > self.inserted_count() {
            if !self.blocked.contains_key(&stream_id)
                && self.blocked.len() as u64 >= self.maximum_blocked_streams
            {
                return Err(DecoderError::Decompression(
                    "limit on the number of blocked streams exceeded",
                ));
            }
            self.blocked.insert(stream_id, required_insert_count);
            return Ok(Decoded::Blocked(required_insert_count));
        }
        self.blocked.remove(&stream_id);

        let mut fields = Vec::new();
        let mut largest_reference = None::<u64>;
        let mut reference = |absolute: u64| -> Result<u64, DecoderError> {
            if absolute >= required_insert_count {
                return Err(DecoderError::Decompression(
                    "reference beyond the required insert count",
                ));
            }
            largest_reference = Some(largest_reference.map_or(absolute, |l| l.max(absolute)));
            Ok(absolute)
        };
        while let Some(&first) = buf.first() {
            let truncated = DecoderError::Decompression("truncated field line");
            if first & 0x80 != 0 {
                // Indexed Field Line
                let (flags, index) = get_int(&mut buf, 6)?.ok_or(truncated)?;
                if flags & 0b01 != 0 {
                    let field = static_entry(index)?;
                    fields.push((field.0.to_vec(), field.1.to_vec()));
                } else {
                    let absolute = reference(
                        base.checked_sub(index + 1)
                            .ok_or(DecoderError::Decompression("invalid relative index"))?,
                    )?;
                    let entry = self.dynamic_entry(absolute)?;
                    fields.push((entry.name.clone(), entry.value.clone()));
                }
            } else if first & 0x40 != 0 {
                // Literal Field Line With Name Reference
                let (flags, index) = get_int(&mut buf, 4)?.ok_or(truncated.clone())?;
                let value = get_string(&mut buf, 7)?.ok_or(truncated)?;
                let name = if flags & 0b0001 != 0 {
                    static_entry(index)?.0.to_vec()
                } else {
                    let absolute = reference(
                        base.checked_sub(index + 1)
                            .ok_or(DecoderError::Decompression("invalid relative index"))?,
                    )?;
                    self.dynamic_entry(absolute)?.name.clone()
                };
                fields.push((name, value));
            } else if first & 0x20 != 0 {
                // Literal Field Line With Literal Name
                let name = get_string(&mut buf, 3)?.ok_or(truncated.clone())?;
                let value = get_string(&mut buf, 7)?.ok_or(truncated)?;
                fields.push((name, value));
            } else if first & 0x10 != 0 {
                // Indexed Field Line With Post-Base Index
                let (_, index) = get_int(&mut buf, 4)?.ok_or(truncated)?;
                let absolute = reference(
                    base.checked_add(index)
                        .ok_or(DecoderError::Decompression("invalid post-base index"))?,
                )?;
                let entry = self.dynamic_entry(absolute)?;
                fields.push((entry.name.clone(), entry.value.clone()));
            } else {
                // Literal Field Line With Post-Base Name Reference
                let (_, index) = get_int(&mut buf, 3)?.ok_or(truncated.clone())?;
                let value = get_string(&mut buf, 7)?.ok_or(truncated)?;
                let absolute = reference(
                    base.checked_add(index)
                        .ok_or(DecoderError::Decompression("invalid post-base index"))?,
                )?;
                fields.push((self.dynamic_entry(absolute)?.name.clone(), value));
            }
        }

        if required_insert_count > 0
            && largest_reference.map(|l| l + 1) != Some(required_insert_count)
        {
            // RFC 9204 section 2.2.3
            return Err(DecoderError::Decompression(
                "required insert count larger than needed",
            ));
        }
        self.on_decoding_completed(stream_id, required_insert_count);
        Ok(Decoded::Fields(fields))
    }

    fn dynamic_entry(&self, absolute: u64) -> Result<&Entry, DecoderError> {
        self.lookup(absolute)
            .ok_or(DecoderError::Decompression("dynamic table entry not found"))
    }

    fn decode_required_insert_count(&self, encoded: u64) -> Result<u64, DecoderError> {
        // quiche QpackDecodeRequiredInsertCount (RFC 9204 section 4.5.1.1)
        if encoded == 0 {
            return Ok(0);
        }
        let invalid = DecoderError::Decompression("invalid required insert count");
        let full_range = 2 * self.max_entries;
        if encoded > full_range {
            return Err(invalid);
        }
        let max_value = self.inserted_count() + self.max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut required = max_wrapped + encoded - 1;
        if required > max_value {
            if required <= full_range {
                return Err(invalid);
            }
            required -= full_range;
        }
        if required == 0 {
            return Err(invalid);
        }
        Ok(required)
    }

    fn on_decoding_completed(&mut self, stream_id: u64, required_insert_count: u64) {
        match self.policy {
            Policy::Chromium => {
                // QpackDecoder::OnDecodingCompleted
                if required_insert_count > 0 {
                    put_int(&mut self.out, 7, 1, stream_id);
                    if self.known_received_count < required_insert_count {
                        self.known_received_count = required_insert_count;
                    }
                }
                let inserted = self.inserted_count();
                if self.known_received_count < inserted {
                    put_int(&mut self.out, 6, 0b00, inserted - self.known_received_count);
                    self.known_received_count = inserted;
                }
            }
            Policy::Neqo => {
                // neqo Decoder::header_ack
                if required_insert_count != 0 {
                    put_int(&mut self.out, 7, 1, stream_id);
                    if required_insert_count > self.known_received_count {
                        self.known_received_count = required_insert_count;
                    }
                }
            }
        }
    }

    /// A request stream was abandoned before its end: forget it and, if
    /// the policy says so, send a Stream Cancellation.
    pub(crate) fn cancel_stream(&mut self, stream_id: u64) {
        let send = match self.policy {
            // QpackDecoder::OnStreamReset
            Policy::Chromium => self.maximum_capacity > 0,
            // neqo Decoder::cancel_stream
            Policy::Neqo => self.capacity > 0,
        };
        if send {
            self.blocked.remove(&stream_id);
            put_int(&mut self.out, 6, 0b01, stream_id);
        }
    }

    /// Forgets a blocked stream without telling the encoder.
    pub(crate) fn forget_stream(&mut self, stream_id: u64) {
        self.blocked.remove(&stream_id);
    }
}

fn malformed() -> DecoderError {
    DecoderError::EncoderStream("malformed encoder instruction")
}

/// The length of the encoder instruction at the start of `buf` (not
/// empty), without decoding it: `Ok(len)` if `buf` holds all of it, and
/// `Err(needed)` with a lower bound of its length otherwise.
fn instruction_len(buf: &[u8]) -> Result<Result<usize, usize>, DecoderError> {
    // The prefixed integers of the instruction, each with the size of its
    // prefix and whether it is the length of a string that follows.
    let fields: &[(u8, bool)] = if buf[0] & 0x80 != 0 {
        // Insert With Name Reference
        &[(6, false), (7, true)]
    } else if buf[0] & 0x40 != 0 {
        // Insert With Literal Name
        &[(5, true), (7, true)]
    } else {
        // Set Dynamic Table Capacity, Duplicate
        &[(5, false)]
    };
    let mut len = 0;
    for &(size, string) in fields {
        let mut rest = buf.get(len..).unwrap_or_default();
        if rest.is_empty() {
            return Ok(Err(len + 1));
        }
        let Some((_, value)) = get_int(&mut rest, size).map_err(|_| malformed())? else {
            return Ok(Err(buf.len() + 1));
        };
        len = buf.len() - rest.len();
        if string {
            len = usize::try_from(value)
                .ok()
                .and_then(|value| len.checked_add(value))
                .ok_or_else(malformed)?;
        }
    }
    Ok(if len <= buf.len() { Ok(len) } else { Err(len) })
}

fn static_entry(index: u64) -> Result<(&'static [u8], &'static [u8]), DecoderError> {
    StaticTable::get(index as usize)
        .map(|f| (&f.name[..], &f.value[..]))
        .map_err(|_| DecoderError::Decompression("invalid static table index"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::wire::put_string;
    use crate::fingerprint::Huffman;

    /// Set Dynamic Table Capacity 4096, then one instruction of each kind:
    /// literal name, static name reference, dynamic name reference and
    /// Duplicate, with a value long enough to span many reads.
    fn instructions() -> Vec<u8> {
        let long = vec![b'v'; 1000];
        let mut out = Vec::new();
        put_int(&mut out, 5, 0b001, 4096);
        put_string(&mut out, 5, 0b01, b"x-name", Huffman::Always);
        put_string(&mut out, 7, 0, &long, Huffman::Always);
        put_int(&mut out, 6, 0b11, 0);
        put_string(&mut out, 7, 0, b"example.com", Huffman::IfShorter);
        put_int(&mut out, 6, 0b10, 1);
        put_string(&mut out, 7, 0, b"short", Huffman::IfShorter);
        put_int(&mut out, 5, 0b000, 0);
        out
    }

    fn table(decoder: &Decoder) -> Vec<(Vec<u8>, Vec<u8>)> {
        decoder
            .entries
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect()
    }

    #[test]
    fn instructions_in_any_pieces() {
        let input = instructions();
        let mut whole = Decoder::new(Policy::Chromium, 4096, 16);
        whole.on_encoder_stream_data(&input).unwrap();
        assert_eq!(whole.inserted_count(), 4);
        assert_eq!(
            table(&whole)[1],
            (b":authority".to_vec(), b"example.com".to_vec())
        );
        assert_eq!(table(&whole)[3], (b"x-name".to_vec(), b"short".to_vec()));

        let mut bytewise = Decoder::new(Policy::Chromium, 4096, 16);
        for byte in &input {
            bytewise
                .on_encoder_stream_data(std::slice::from_ref(byte))
                .unwrap();
            // Only the start of one instruction waits.
            assert!(bytewise.pending_input.len() < 1100);
        }
        assert_eq!(table(&bytewise), table(&whole));
        assert!(bytewise.pending_input.is_empty());
    }

    #[test]
    fn oversized_instruction_is_rejected_at_once() {
        let mut decoder = Decoder::new(Policy::Chromium, 100, 16);
        decoder
            .on_encoder_stream_data(&[0x20 | 31, 100 - 31])
            .unwrap();
        // Insert With Literal Name whose name claims a megabyte: rejected
        // from its length prefix, before the name arrives.
        let mut prefix = Vec::new();
        put_int(&mut prefix, 5, 0b010, 1 << 20);
        assert!(matches!(
            decoder.on_encoder_stream_data(&prefix),
            Err(DecoderError::EncoderStream(_))
        ));

        // Without a dynamic table, no insert is acceptable.
        let mut decoder = Decoder::new(Policy::Neqo, 0, 0);
        let mut prefix = Vec::new();
        put_int(&mut prefix, 6, 0b11, 0);
        put_int(&mut prefix, 7, 0, 100);
        assert!(decoder.on_encoder_stream_data(&prefix).is_err());
    }
}
