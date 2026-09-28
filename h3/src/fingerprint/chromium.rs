// Ported from quiche (https://github.com/google/quiche), revision
// 2c4a124642f095f995cd2e9e2fe10decc08df662:
// quiche/quic/core/qpack/qpack_encoder.cc, qpack_header_table.cc,
// new_qpack_blocking_manager.cc and value_splitting_header_list.cc.
//
// Copyright (c) 2018, 2019 and 2024 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in licenses/quiche-LICENSE at the root of this repository.

//! Port of quiche's QPACK encoder (`QpackEncoder`, `QpackEncoderHeaderTable`,
//! `NewQpackBlockingManager`, `ValueSplittingHeaderList`) as shipped in
//! Chrome 153 (quiche revision 2c4a124642f095f995cd2e9e2fe10decc08df662).
//!
//! The structure follows the C++ code closely so the two can be compared
//! line by line; names are kept where they carry meaning.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::wire::{put_int, put_string};
use super::{static_find, EncoderError, Huffman, StaticMatch};

/// `kDrainingFraction`: the oldest quarter of the table is not referenced.
const DRAINING_FRACTION: f32 = 0.25;
/// `kMaxBytesBufferedByStream` of `QpackEncoderStreamSender`.
const MAX_BYTES_BUFFERED_BY_STREAM: usize = 64 * 1024;
/// `kQpackEntrySizeOverhead` (RFC 9204 section 3.2.1).
const ENTRY_OVERHEAD: u64 = 32;

fn entry_size(name: &[u8], value: &[u8]) -> u64 {
    (name.len() + value.len()) as u64 + ENTRY_OVERHEAD
}

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Entry {
    fn size(&self) -> u64 {
        entry_size(&self.name, &self.value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchType {
    NameAndValue,
    Name,
    NoMatch,
}

#[derive(Debug, Clone, Copy)]
struct MatchResult {
    match_type: MatchType,
    is_static: bool,
    index: u64,
}

/// `QpackEncoderHeaderTable` with its `QpackHeaderTableBase`.
#[derive(Debug, Default)]
struct HeaderTable {
    /// Oldest entry first.
    entries: VecDeque<Entry>,
    dynamic_table_size: u64,
    dynamic_table_capacity: u64,
    maximum_dynamic_table_capacity: u64,
    max_entries: u64,
    dropped_entry_count: u64,
    /// Latest absolute index of each name/value pair, by name.
    dynamic_index: HashMap<Vec<u8>, HashMap<Vec<u8>, u64>>,
    /// Latest absolute index of each name.
    dynamic_name_index: HashMap<Vec<u8>, u64>,
}

impl HeaderTable {
    fn inserted_entry_count(&self) -> u64 {
        self.entries.len() as u64 + self.dropped_entry_count
    }

    fn insert_entry(&mut self, name: &[u8], value: &[u8]) -> u64 {
        debug_assert!(entry_size(name, value) <= self.dynamic_table_capacity);
        let index = self.inserted_entry_count();
        let size = entry_size(name, value);
        self.evict_down_to_capacity(self.dynamic_table_capacity.saturating_sub(size));
        self.dynamic_table_size += size;
        self.entries.push_back(Entry {
            name: name.to_vec(),
            value: value.to_vec(),
        });
        self.dynamic_index
            .entry(name.to_vec())
            .or_default()
            .insert(value.to_vec(), index);
        self.dynamic_name_index.insert(name.to_vec(), index);
        index
    }

    fn find_header_field(&self, name: &[u8], value: &[u8]) -> MatchResult {
        if let Some(StaticMatch {
            index,
            value_matches: true,
        }) = static_find(name, value)
        {
            return MatchResult {
                match_type: MatchType::NameAndValue,
                is_static: true,
                index,
            };
        }
        if let Some(&index) = self.dynamic_index.get(name).and_then(|v| v.get(value)) {
            return MatchResult {
                match_type: MatchType::NameAndValue,
                is_static: false,
                index,
            };
        }
        self.find_header_name(name)
    }

    fn find_header_name(&self, name: &[u8]) -> MatchResult {
        if let Some(StaticMatch { index, .. }) = static_find(name, &[]) {
            return MatchResult {
                match_type: MatchType::Name,
                is_static: true,
                index,
            };
        }
        if let Some(&index) = self.dynamic_name_index.get(name) {
            return MatchResult {
                match_type: MatchType::Name,
                is_static: false,
                index,
            };
        }
        MatchResult {
            match_type: MatchType::NoMatch,
            is_static: false,
            index: 0,
        }
    }

    fn max_insert_size_without_evicting_given_entry(&self, index: u64) -> u64 {
        if index > self.inserted_entry_count() {
            return self.dynamic_table_capacity;
        }
        // Free space plus the entries older than `index`.
        let evictable = index.saturating_sub(self.dropped_entry_count) as usize;
        self.dynamic_table_capacity - self.dynamic_table_size
            + self
                .entries
                .iter()
                .take(evictable)
                .map(Entry::size)
                .sum::<u64>()
    }

    fn draining_index(&self, draining_fraction: f32) -> u64 {
        // C++: `const uint64_t required_space = float * uint64_t;`
        let required_space = (draining_fraction * self.dynamic_table_capacity as f32) as u64;
        let mut space_above_draining_index = self.dynamic_table_capacity - self.dynamic_table_size;
        if self.entries.is_empty() || space_above_draining_index >= required_space {
            return self.dropped_entry_count;
        }
        let mut it = self.entries.iter();
        let mut entry_index = self.dropped_entry_count;
        while space_above_draining_index < required_space {
            let entry = it.next().expect("loop ends before the table does");
            space_above_draining_index += entry.size();
            entry_index += 1;
            if entry_index == self.inserted_entry_count() {
                return self.inserted_entry_count();
            }
        }
        entry_index
    }

    fn set_dynamic_table_capacity(&mut self, capacity: u64) -> bool {
        if capacity > self.maximum_dynamic_table_capacity {
            return false;
        }
        self.dynamic_table_capacity = capacity;
        self.evict_down_to_capacity(capacity);
        true
    }

    fn set_maximum_dynamic_table_capacity(&mut self, maximum: u64) -> bool {
        if self.maximum_dynamic_table_capacity == 0 {
            self.maximum_dynamic_table_capacity = maximum;
            self.max_entries = maximum / 32;
            return true;
        }
        maximum == self.maximum_dynamic_table_capacity
    }

    fn evict_down_to_capacity(&mut self, capacity: u64) {
        while self.dynamic_table_size > capacity {
            self.remove_entry_from_end();
        }
    }

    fn remove_entry_from_end(&mut self) {
        let entry = self.entries.pop_front().expect("table is not empty");
        let index = self.dropped_entry_count;
        if let Some(values) = self.dynamic_index.get_mut(&entry.name) {
            if values.get(&entry.value) == Some(&index) {
                values.remove(&entry.value);
                if values.is_empty() {
                    self.dynamic_index.remove(&entry.name);
                }
            }
        }
        if self.dynamic_name_index.get(&entry.name) == Some(&index) {
            self.dynamic_name_index.remove(&entry.name);
        }
        self.dynamic_table_size -= entry.size();
        self.dropped_entry_count += 1;
    }
}

/// `NewQpackBlockingManager::IndexSet`: the smallest and largest absolute
/// index a field section references.
#[derive(Debug, Clone, Copy)]
struct IndexSet {
    min_index: u64,
    max_index: u64,
}

impl Default for IndexSet {
    fn default() -> Self {
        Self {
            min_index: u64::MAX,
            max_index: 0,
        }
    }
}

impl IndexSet {
    fn insert(&mut self, index: u64) {
        self.max_index = self.max_index.max(index);
        self.min_index = self.min_index.min(index);
    }

    fn is_empty(&self) -> bool {
        self.min_index > self.max_index
    }

    fn required_insert_count(&self) -> u64 {
        self.max_index + 1
    }
}

/// `NewQpackBlockingManager`.
#[derive(Debug, Default)]
struct BlockingManager {
    /// Unacknowledged field sections per stream, oldest first.
    stream_map: HashMap<u64, Vec<IndexSet>>,
    blocked_streams: HashSet<u64>,
    min_index_reference_counts: BTreeMap<u64, u64>,
    known_received_count: u64,
}

impl BlockingManager {
    fn max_required_insert_count(blocks: &[IndexSet]) -> u64 {
        blocks
            .iter()
            .map(IndexSet::required_insert_count)
            .max()
            .unwrap_or(0)
    }

    fn on_header_acknowledgement(&mut self, stream_id: u64) -> bool {
        let Some(blocks) = self.stream_map.get_mut(&stream_id) else {
            return false;
        };
        if blocks.is_empty() {
            return false;
        }
        let acked = blocks.remove(0);
        let now_empty = blocks.is_empty();
        if self.known_received_count < acked.required_insert_count() {
            self.increase_known_received_count(acked.required_insert_count());
        }
        self.dec_min_index_reference_counts(acked.min_index);
        let mut ok = true;
        if now_empty {
            if self.blocked_streams.remove(&stream_id) {
                ok = false;
            }
            self.stream_map.remove(&stream_id);
        }
        ok
    }

    fn increase_known_received_count(&mut self, new_known_received_count: u64) {
        if new_known_received_count <= self.known_received_count {
            return;
        }
        self.known_received_count = new_known_received_count;
        let known = self.known_received_count;
        let stream_map = &self.stream_map;
        self.blocked_streams.retain(|id| {
            stream_map
                .get(id)
                .is_some_and(|blocks| Self::max_required_insert_count(blocks) > known)
        });
    }

    fn on_stream_cancellation(&mut self, stream_id: u64) {
        let Some(blocks) = self.stream_map.remove(&stream_id) else {
            return;
        };
        for block in blocks {
            self.dec_min_index_reference_counts(block.min_index);
        }
        self.blocked_streams.remove(&stream_id);
    }

    fn on_insert_count_increment(&mut self, increment: u64) -> bool {
        let Some(count) = self.known_received_count.checked_add(increment) else {
            return false;
        };
        self.increase_known_received_count(count);
        true
    }

    fn on_header_block_sent(&mut self, stream_id: u64, indices: IndexSet) {
        debug_assert!(!indices.is_empty());
        *self
            .min_index_reference_counts
            .entry(indices.min_index)
            .or_insert(0) += 1;
        let blocks = self.stream_map.entry(stream_id).or_default();
        blocks.push(indices);
        if Self::max_required_insert_count(blocks) > self.known_received_count {
            self.blocked_streams.insert(stream_id);
        } else {
            self.blocked_streams.remove(&stream_id);
        }
    }

    fn blocking_allowed_on_stream(&self, stream_id: u64, maximum_blocked_streams: u64) -> bool {
        (self.blocked_streams.len() as u64) < maximum_blocked_streams
            || self.blocked_streams.contains(&stream_id)
    }

    fn smallest_blocking_index(&self) -> u64 {
        self.min_index_reference_counts
            .keys()
            .next()
            .copied()
            .unwrap_or(u64::MAX)
    }

    fn dec_min_index_reference_counts(&mut self, min_index: u64) {
        if let Some(count) = self.min_index_reference_counts.get_mut(&min_index) {
            if *count == 1 {
                self.min_index_reference_counts.remove(&min_index);
            } else {
                *count -= 1;
            }
        }
    }
}

/// A field line representation of the first pass; dynamic indices are
/// absolute until the second pass.
enum Representation {
    Indexed {
        is_static: bool,
        index: u64,
    },
    LiteralNameReference {
        is_static: bool,
        index: u64,
        value: Vec<u8>,
    },
    Literal {
        name: Vec<u8>,
        value: Vec<u8>,
    },
}

/// quiche's `QpackEncoder`.
#[derive(Debug)]
pub(crate) struct ChromiumEncoder {
    huffman: Huffman,
    cookie_crumbling: bool,
    /// `qpack_maximum_dynamic_table_capacity_` of the session.
    local_max_capacity: u64,
    header_table: HeaderTable,
    maximum_blocked_streams: u64,
    blocking_manager: BlockingManager,
    /// `QpackEncoderStreamSender::buffer_`: instructions not yet flushed.
    buffer: Vec<u8>,
    /// Instructions flushed to the encoder stream, not yet written.
    flushed: Vec<u8>,
}

impl ChromiumEncoder {
    pub(crate) fn new(local_max_capacity: u64, huffman: Huffman, cookie_crumbling: bool) -> Self {
        Self {
            huffman,
            cookie_crumbling,
            local_max_capacity,
            header_table: HeaderTable::default(),
            maximum_blocked_streams: 0,
            blocking_manager: BlockingManager::default(),
            buffer: Vec::new(),
            flushed: Vec::new(),
        }
    }

    /// `QuicSpdySession::OnSetting` for the QPACK settings of the server.
    /// Applied for remembered settings on 0-RTT and again for the SETTINGS
    /// frame, as quiche does.
    pub(crate) fn on_setting(&mut self, id: u64, value: u64) -> Result<(), EncoderError> {
        match id {
            super::setting::QPACK_MAX_TABLE_CAPACITY => {
                if !self.header_table.set_maximum_dynamic_table_capacity(value) {
                    return Err(EncoderError::SettingsMismatch);
                }
                self.set_dynamic_table_capacity(value.min(self.local_max_capacity));
            }
            super::setting::QPACK_BLOCKED_STREAMS => {
                if value < self.maximum_blocked_streams {
                    return Err(EncoderError::SettingsMismatch);
                }
                self.maximum_blocked_streams = value;
            }
            _ => {}
        }
        Ok(())
    }

    /// `QpackEncoder::SetDynamicTableCapacity`: the instruction is buffered,
    /// not flushed; it goes out with the next field section.
    fn set_dynamic_table_capacity(&mut self, capacity: u64) {
        put_int(&mut self.buffer, 5, 0b001, capacity);
        let ok = self.header_table.set_dynamic_table_capacity(capacity);
        debug_assert!(ok);
    }

    /// Takes the instructions flushed to the encoder stream.
    pub(crate) fn take_instructions(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.flushed)
    }

    /// `QpackEncoder::EncodeHeaderList`: appends the encoded field section
    /// to `out`; encoder-stream instructions are left for
    /// [`Self::take_instructions`]. `buffered` is the number of
    /// encoder-stream bytes not yet written to QUIC (quiche's
    /// `NumBytesBuffered` of the stream).
    pub(crate) fn encode_header_list(
        &mut self,
        stream_id: u64,
        header_list: &[(&[u8], &[u8])],
        buffered: usize,
        out: &mut Vec<u8>,
    ) {
        let mut referred_indices = IndexSet::default();
        let representations =
            self.first_pass_encode(stream_id, header_list, buffered, &mut referred_indices);
        let required_insert_count = if referred_indices.is_empty() {
            0
        } else {
            referred_indices.required_insert_count()
        };
        if !referred_indices.is_empty() {
            self.blocking_manager
                .on_header_block_sent(stream_id, referred_indices);
        }
        self.second_pass_encode(representations, required_insert_count, out)
    }

    fn first_pass_encode(
        &mut self,
        stream_id: u64,
        header_list: &[(&[u8], &[u8])],
        buffered: usize,
        referred_indices: &mut IndexSet,
    ) -> Vec<Representation> {
        // QpackEncoderStreamSender::CanWrite(): the stream's unsent bytes plus
        // the instructions not yet flushed.
        let can_write_to_encoder_stream =
            buffered + self.flushed.len() + self.buffer.len() <= MAX_BYTES_BUFFERED_BY_STREAM;
        let mut representations = Vec::with_capacity(header_list.len());
        let known_received_count = self.blocking_manager.known_received_count;
        let mut smallest_non_evictable_index = self
            .blocking_manager
            .smallest_blocking_index()
            .min(known_received_count);
        let draining_index = self.header_table.draining_index(DRAINING_FRACTION);
        let blocking_allowed = self
            .blocking_manager
            .blocking_allowed_on_stream(stream_id, self.maximum_blocked_streams);

        for (name, value) in value_splitting(header_list, self.cookie_crumbling) {
            let mut match_result = self.header_table.find_header_field(name, value);

            if match_result.match_type == MatchType::NameAndValue {
                if match_result.is_static {
                    representations.push(Representation::Indexed {
                        is_static: true,
                        index: match_result.index,
                    });
                    continue;
                }

                if match_result.index >= draining_index {
                    // C++: `!(!blocking_allowed_on_stream &&
                    // match_result.index >= known_received_count)`
                    if blocking_allowed || match_result.index < known_received_count {
                        referred_indices.insert(match_result.index);
                        representations.push(Representation::Indexed {
                            is_static: false,
                            index: match_result.index,
                        });
                        smallest_non_evictable_index =
                            smallest_non_evictable_index.min(match_result.index);
                        continue;
                    }
                } else if blocking_allowed
                    && entry_size(name, value)
                        <= self
                            .header_table
                            .max_insert_size_without_evicting_given_entry(
                                smallest_non_evictable_index.min(match_result.index),
                            )
                    && can_write_to_encoder_stream
                {
                    // Duplicate the draining entry instead of referencing it.
                    let relative =
                        self.header_table.inserted_entry_count() - match_result.index - 1;
                    put_int(&mut self.buffer, 5, 0b000, relative);
                    let new_index = self.header_table.insert_entry(name, value);
                    referred_indices.insert(new_index);
                    representations.push(Representation::Indexed {
                        is_static: false,
                        index: new_index,
                    });
                    smallest_non_evictable_index =
                        smallest_non_evictable_index.min(match_result.index);
                    continue;
                }

                // The match cannot be used.
                let name_only = self.header_table.find_header_name(name);
                if name_only.match_type != MatchType::Name
                    || (name_only.is_static == match_result.is_static
                        && name_only.index == match_result.index)
                {
                    representations.push(Representation::Literal {
                        name: name.to_vec(),
                        value: value.to_vec(),
                    });
                    continue;
                }
                match_result = name_only;
            }

            match match_result.match_type {
                MatchType::Name if match_result.is_static => {
                    if blocking_allowed
                        && entry_size(name, value)
                            <= self
                                .header_table
                                .max_insert_size_without_evicting_given_entry(
                                    smallest_non_evictable_index,
                                )
                        && can_write_to_encoder_stream
                    {
                        put_int(&mut self.buffer, 6, 0b11, match_result.index);
                        put_string(&mut self.buffer, 7, 0, value, self.huffman);
                        let new_index = self.header_table.insert_entry(name, value);
                        referred_indices.insert(new_index);
                        representations.push(Representation::Indexed {
                            is_static: false,
                            index: new_index,
                        });
                        smallest_non_evictable_index = smallest_non_evictable_index.min(new_index);
                        continue;
                    }
                    representations.push(Representation::LiteralNameReference {
                        is_static: true,
                        index: match_result.index,
                        value: value.to_vec(),
                    });
                }
                MatchType::Name => {
                    if blocking_allowed
                        && entry_size(name, value)
                            <= self
                                .header_table
                                .max_insert_size_without_evicting_given_entry(
                                    smallest_non_evictable_index.min(match_result.index),
                                )
                        && can_write_to_encoder_stream
                    {
                        let relative =
                            self.header_table.inserted_entry_count() - match_result.index - 1;
                        put_int(&mut self.buffer, 6, 0b10, relative);
                        put_string(&mut self.buffer, 7, 0, value, self.huffman);
                        let new_index = self.header_table.insert_entry(name, value);
                        referred_indices.insert(new_index);
                        representations.push(Representation::Indexed {
                            is_static: false,
                            index: new_index,
                        });
                        smallest_non_evictable_index =
                            smallest_non_evictable_index.min(match_result.index);
                        continue;
                    }
                    if (blocking_allowed || match_result.index < known_received_count)
                        && match_result.index >= draining_index
                    {
                        referred_indices.insert(match_result.index);
                        representations.push(Representation::LiteralNameReference {
                            is_static: false,
                            index: match_result.index,
                            value: value.to_vec(),
                        });
                        smallest_non_evictable_index =
                            smallest_non_evictable_index.min(match_result.index);
                        continue;
                    }
                    representations.push(Representation::Literal {
                        name: name.to_vec(),
                        value: value.to_vec(),
                    });
                }
                MatchType::NoMatch => {
                    if blocking_allowed
                        && entry_size(name, value)
                            <= self
                                .header_table
                                .max_insert_size_without_evicting_given_entry(
                                    smallest_non_evictable_index,
                                )
                        && can_write_to_encoder_stream
                    {
                        put_string(&mut self.buffer, 5, 0b01, name, self.huffman);
                        put_string(&mut self.buffer, 7, 0, value, self.huffman);
                        let new_index = self.header_table.insert_entry(name, value);
                        referred_indices.insert(new_index);
                        representations.push(Representation::Indexed {
                            is_static: false,
                            index: new_index,
                        });
                        smallest_non_evictable_index = smallest_non_evictable_index.min(new_index);
                        continue;
                    }
                    representations.push(Representation::Literal {
                        name: name.to_vec(),
                        value: value.to_vec(),
                    });
                }
                MatchType::NameAndValue => unreachable!("handled above"),
            }
        }

        if can_write_to_encoder_stream {
            // QpackEncoderStreamSender::Flush()
            self.flushed.append(&mut self.buffer);
        }
        representations
    }

    fn second_pass_encode(
        &self,
        representations: Vec<Representation>,
        required_insert_count: u64,
        out: &mut Vec<u8>,
    ) {
        let encoded_ric = if required_insert_count == 0 {
            0
        } else {
            required_insert_count % (2 * self.header_table.max_entries) + 1
        };
        put_int(out, 8, 0, encoded_ric);
        // Base == Required Insert Count: Delta Base 0, sign 0.
        put_int(out, 7, 0, 0);
        let base = required_insert_count;
        for representation in representations {
            match representation {
                Representation::Indexed { is_static, index } => {
                    let index = if is_static { index } else { base - index - 1 };
                    put_int(out, 6, 0b10 | u8::from(is_static), index);
                }
                Representation::LiteralNameReference {
                    is_static,
                    index,
                    value,
                } => {
                    let index = if is_static { index } else { base - index - 1 };
                    put_int(out, 4, 0b0100 | u8::from(is_static), index);
                    put_string(out, 7, 0, &value, self.huffman);
                }
                Representation::Literal { name, value } => {
                    put_string(out, 3, 0b0010, &name, self.huffman);
                    put_string(out, 7, 0, &value, self.huffman);
                }
            }
        }
    }

    /// `OnInsertCountIncrement` from the peer's decoder stream.
    pub(crate) fn on_insert_count_increment(&mut self, increment: u64) -> Result<(), EncoderError> {
        if increment == 0 {
            return Err(EncoderError::DecoderStream("Invalid increment value 0."));
        }
        if !self.blocking_manager.on_insert_count_increment(increment) {
            return Err(EncoderError::DecoderStream(
                "Insert Count Increment instruction causes overflow.",
            ));
        }
        if self.blocking_manager.known_received_count > self.header_table.inserted_entry_count() {
            return Err(EncoderError::DecoderStream(
                "Increment value raises known received count beyond inserted entry count.",
            ));
        }
        Ok(())
    }

    /// `OnHeaderAcknowledgement` from the peer's decoder stream.
    pub(crate) fn on_header_acknowledgement(&mut self, stream_id: u64) -> Result<(), EncoderError> {
        if !self.blocking_manager.on_header_acknowledgement(stream_id) {
            return Err(EncoderError::DecoderStream(
                "Header Acknowledgement received for stream with no outstanding header blocks.",
            ));
        }
        Ok(())
    }

    /// `OnStreamCancellation` from the peer's decoder stream.
    pub(crate) fn on_stream_cancellation(&mut self, stream_id: u64) {
        self.blocking_manager.on_stream_cancellation(stream_id);
    }
}

/// `ValueSplittingHeaderList`: cookies split at `;` (skipping one following
/// space) when crumbling is enabled; other values split at NUL, which is
/// how quiche's header block represents repeated fields.
fn value_splitting<'a>(
    header_list: &[(&'a [u8], &'a [u8])],
    cookie_crumbling: bool,
) -> Vec<(&'a [u8], &'a [u8])> {
    let mut out = Vec::with_capacity(header_list.len());
    for &(name, value) in header_list {
        let separator = if name == b"cookie" {
            if !cookie_crumbling {
                out.push((name, value));
                continue;
            }
            b';'
        } else {
            b'\0'
        };
        let mut start = 0;
        loop {
            match value[start..].iter().position(|&b| b == separator) {
                None => {
                    out.push((name, &value[start..]));
                    break;
                }
                Some(offset) => {
                    let end = start + offset;
                    out.push((name, &value[start..end]));
                    start = end + 1;
                    if separator == b';' && value.get(start) == Some(&b' ') {
                        start += 1;
                    }
                }
            }
        }
    }
    out
}
