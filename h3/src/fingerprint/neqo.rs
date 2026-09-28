// Ported from neqo (https://github.com/mozilla/neqo), v0.30.1, commit
// e2a2a7459b8b51778b50209251a61fc5ca020893: neqo-qpack/src/encoder.rs,
// table.rs and header_block.rs.
//
// Copyright (c) 2019 Mozilla Foundation.
// Licensed under the Apache License, Version 2.0 <licenses/neqo-LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <licenses/neqo-LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option; used here under the MIT license.

//! Port of neqo's QPACK encoder (`neqo_qpack::Encoder`, `HeaderTable`,
//! `HeaderEncoder`) as shipped in Firefox 156 (neqo v0.30.1, commit
//! e2a2a7459b8b51778b50209251a61fc5ca020893).
//!
//! Also encodes Safari's HTTP/3 stack ([`InsertPolicy::Apple`]): the table
//! bookkeeping (capacity, acknowledgments, blocked streams) is neqo's, what
//! differs is which fields go into the dynamic table. See [`InsertPolicy`].

use std::collections::{HashMap, HashSet, VecDeque};

use super::wire::{put_int, put_string};
use super::{static_find, EncoderError, FieldLines, Huffman};

/// `ADDITIONAL_TABLE_ENTRY_SIZE`.
pub(super) const ENTRY_OVERHEAD: u64 = 32;

#[derive(Debug)]
pub(super) struct Entry {
    /// Absolute index.
    pub(super) base: u64,
    pub(super) name: Vec<u8>,
    pub(super) value: Vec<u8>,
    refs: u64,
}

impl Entry {
    pub(super) fn size(&self) -> u64 {
        (self.name.len() + self.value.len()) as u64 + ENTRY_OVERHEAD
    }

    fn can_reduce(&self, first_not_acked: u64) -> bool {
        self.refs == 0 && self.base < first_not_acked
    }
}

struct LookupResult {
    index: u64,
    static_table: bool,
    value_matches: bool,
}

/// neqo's `HeaderTable` in its encoder role.
#[derive(Debug, Default)]
pub(super) struct HeaderTable {
    /// Newest entry first.
    pub(super) dynamic: VecDeque<Entry>,
    capacity: u64,
    used: u64,
    /// Number of inserted entries.
    pub(super) base: u64,
    pub(super) acked_inserts_cnt: u64,
}

impl HeaderTable {
    fn entry_mut(&mut self, index: u64) -> &mut Entry {
        let inx = (self.base - index - 1) as usize;
        &mut self.dynamic[inx]
    }

    pub(super) fn add_ref(&mut self, index: u64) {
        self.entry_mut(index).refs += 1;
    }

    fn remove_ref(&mut self, index: u64) {
        let entry = self.entry_mut(index);
        debug_assert!(entry.refs > 0);
        entry.refs = entry.refs.saturating_sub(1);
    }

    fn lookup(&self, name: &[u8], value: &[u8], can_block: bool) -> Option<LookupResult> {
        let static_match = static_find(name, value).map(|m| LookupResult {
            index: m.index,
            static_table: true,
            value_matches: m.value_matches,
        });
        if static_match.as_ref().is_some_and(|r| r.value_matches) {
            return static_match;
        }
        let mut name_match = static_match;
        for entry in &self.dynamic {
            if !can_block && entry.base >= self.acked_inserts_cnt {
                continue;
            }
            if entry.name == name {
                if entry.value == value {
                    return Some(LookupResult {
                        index: entry.base,
                        static_table: false,
                        value_matches: true,
                    });
                }
                name_match.get_or_insert(LookupResult {
                    index: entry.base,
                    static_table: false,
                    value_matches: false,
                });
            }
        }
        name_match
    }

    fn evict_to(&mut self, reduce: u64) -> bool {
        while let Some(entry) = self.dynamic.back() {
            if self.used <= reduce {
                break;
            }
            if !entry.can_reduce(self.acked_inserts_cnt) {
                return false;
            }
            self.used -= entry.size();
            self.dynamic.pop_back();
        }
        true
    }

    fn can_evict_to(&self, reduce: u64) -> bool {
        let evictable: u64 = self
            .dynamic
            .iter()
            .rev()
            .take_while(|e| e.can_reduce(self.acked_inserts_cnt))
            .map(Entry::size)
            .sum();
        self.used - evictable <= reduce
    }

    pub(super) fn insert_possible(&self, size: u64) -> bool {
        size <= self.capacity && self.can_evict_to(self.capacity - size)
    }

    pub(super) fn insert(&mut self, name: &[u8], value: &[u8]) -> Option<u64> {
        let entry = Entry {
            base: self.base,
            name: name.to_vec(),
            value: value.to_vec(),
            refs: 0,
        };
        if entry.size() > self.capacity || !self.evict_to(self.capacity - entry.size()) {
            return None;
        }
        self.base += 1;
        self.used += entry.size();
        let index = entry.base;
        self.dynamic.push_front(entry);
        Some(index)
    }

    fn set_capacity(&mut self, cap: u64) -> bool {
        if !self.evict_to(cap) {
            return false;
        }
        self.capacity = cap;
        true
    }

    fn increment_acked(&mut self, increment: u64) -> Result<(), EncoderError> {
        let acked =
            self.acked_inserts_cnt
                .checked_add(increment)
                .ok_or(EncoderError::DecoderStream(
                    "Insert Count Increment overflows.",
                ))?;
        if self.base < acked {
            return Err(EncoderError::DecoderStream(
                "Insert Count Increment beyond the inserted entries.",
            ));
        }
        self.acked_inserts_cnt = acked;
        Ok(())
    }
}

/// neqo's `HeaderEncoder`: one field section.
pub(super) struct HeaderEncoder {
    pub(super) buf: Vec<u8>,
    pub(super) base: u64,
    pub(super) huffman: Huffman,
    pub(super) max_entries: u64,
    pub(super) max_dynamic_index_ref: Option<u64>,
}

impl HeaderEncoder {
    fn new_ref(&mut self, index: u64) {
        self.max_dynamic_index_ref =
            Some(self.max_dynamic_index_ref.map_or(index, |r| r.max(index)));
    }

    pub(super) fn encode_indexed_static(&mut self, index: u64) {
        put_int(&mut self.buf, 6, 0b11, index);
    }

    pub(super) fn encode_indexed_dynamic(&mut self, index: u64) {
        if index < self.base {
            put_int(&mut self.buf, 6, 0b10, self.base - index - 1);
        } else {
            put_int(&mut self.buf, 4, 0b0001, index - self.base);
        }
        self.new_ref(index);
    }

    pub(super) fn encode_literal_with_name_ref(
        &mut self,
        is_static: bool,
        index: u64,
        value: &[u8],
    ) {
        if is_static {
            put_int(&mut self.buf, 4, 0b0101, index);
        } else if index < self.base {
            put_int(&mut self.buf, 4, 0b0100, self.base - index - 1);
            self.new_ref(index);
        } else {
            put_int(&mut self.buf, 3, 0b00000, index - self.base);
            self.new_ref(index);
        }
        put_string(&mut self.buf, 7, 0, value, self.huffman);
    }

    pub(super) fn encode_literal_with_name_literal(&mut self, name: &[u8], value: &[u8]) {
        put_string(&mut self.buf, 3, 0b0010, name, self.huffman);
        put_string(&mut self.buf, 7, 0, value, self.huffman);
    }

    /// Appends the section to `out` as [`Self::finish`] does, but with
    /// Required Insert Count and Delta Base 0 when the section references no
    /// dynamic entry (Safari).
    pub(super) fn finish_zero_base(self, out: &mut Vec<u8>) {
        if self.max_dynamic_index_ref.is_none() {
            put_int(out, 8, 0, 0);
            put_int(out, 7, 0, 0);
            out.extend_from_slice(&self.buf);
        } else {
            self.finish(out);
        }
    }

    /// `encode_header_block_prefix`: without dynamic references the Delta
    /// Base is the table's base, not 0. Appends the section to `out`.
    pub(super) fn finish(self, out: &mut Vec<u8>) {
        let (enc_insert_cnt, delta, negative) =
            self.max_dynamic_index_ref
                .map_or((0, self.base, false), |r| {
                    let req_insert_cnt = r + 1;
                    let encoded = req_insert_cnt % (2 * self.max_entries) + 1;
                    if req_insert_cnt <= self.base {
                        (encoded, self.base - req_insert_cnt, false)
                    } else {
                        (encoded, req_insert_cnt - self.base - 1, true)
                    }
                });
        put_int(out, 8, 0, enc_insert_cnt);
        put_int(out, 7, u8::from(negative), delta);
        out.extend_from_slice(&self.buf);
    }
}

/// How a field gets inserted into the dynamic table, and how a name-only
/// match is picked among several dynamic entries with that name.
///
/// Real neqo (`InsertPolicy::Neqo`) inserts a new name/value pair the first
/// time it is seen and matches the *newest* dynamic entry with a given name.
/// Safari (`InsertPolicy::Apple`) instead: only inserts a field the second
/// time it occurs (tracked in `history`, the last `window` field sections);
/// never inserts `:path`/`content-length`; may insert a name-only entry
/// (empty value) for a name whose value keeps changing; matches the
/// *oldest* dynamic entry with a given name; and, with nothing referenced,
/// encodes Required Insert Count and Delta Base as 0 rather than the
/// table's actual base ([`HeaderEncoder::finish_zero_base`]).
#[derive(Debug)]
pub(super) enum InsertPolicy {
    Neqo,
    Apple {
        /// The field lines of the last `window` field sections, newest last.
        history: VecDeque<FieldLines>,
        window: usize,
    },
}

/// Where a name is found (Safari's lookup; see [`NeqoEncoder::dynamic_name`]/
/// [`NeqoEncoder::dynamic_field`]).
#[derive(Clone, Copy)]
enum NameRef {
    Static(u64),
    Dynamic(u64),
}

/// neqo's `Encoder`; also Safari's ([`InsertPolicy::Apple`]).
#[derive(Debug)]
pub(crate) struct NeqoEncoder {
    pub(super) table: HeaderTable,
    /// `max_table_size`: the local limit of the table capacity.
    max_table_size: u64,
    pub(super) max_entries: u64,
    pub(super) max_blocked_streams: u16,
    max_tracked_streams: usize,
    /// Per stream, the dynamic entries each unacknowledged field section
    /// references, newest first.
    pub(super) unacked_header_blocks: HashMap<u64, VecDeque<HashSet<u64>>>,
    pub(super) blocked_stream_cnt: u16,
    pub(super) huffman: Huffman,
    next_capacity: Option<u64>,
    /// Instructions written to the encoder stream, not yet sent.
    pub(super) out: Vec<u8>,
    policy: InsertPolicy,
}

impl NeqoEncoder {
    pub(crate) fn new(max_table_size: u64, huffman: Huffman, max_tracked_streams: usize) -> Self {
        Self {
            table: HeaderTable::default(),
            max_table_size,
            max_entries: 0,
            max_blocked_streams: 0,
            max_tracked_streams,
            unacked_header_blocks: HashMap::new(),
            blocked_stream_cnt: 0,
            huffman,
            next_capacity: None,
            out: Vec::new(),
            policy: InsertPolicy::Neqo,
        }
    }

    /// Safari's QPACK encoder: neqo's table bookkeeping under
    /// [`InsertPolicy::Apple`], with an insert window of `window` field
    /// sections. Untracked streams never apply (Safari has no such limit),
    /// so `max_tracked_streams` is unbounded.
    pub(crate) fn apple(max_table_size: u64, huffman: Huffman, window: usize) -> Self {
        Self {
            policy: InsertPolicy::Apple {
                history: VecDeque::new(),
                window,
            },
            ..Self::new(max_table_size, huffman, usize::MAX)
        }
    }

    /// `Http3Connection::set_qpack_settings`.
    pub(crate) fn set_qpack_settings(
        &mut self,
        max_table_capacity: u64,
        blocked_streams: u64,
    ) -> Result<(), EncoderError> {
        self.set_max_capacity(max_table_capacity)?;
        self.max_blocked_streams =
            u16::try_from(blocked_streams).map_err(|_| EncoderError::SettingsMismatch)?;
        Ok(())
    }

    fn set_max_capacity(&mut self, cap: u64) -> Result<(), EncoderError> {
        if cap > (1 << 30) - 1 {
            return Err(EncoderError::SettingsMismatch);
        }
        if cap == self.table.capacity {
            return Ok(());
        }
        self.next_capacity = Some(cap.min(self.max_table_size));
        Ok(())
    }

    /// `send_encoder_updates` once the stream is initialized: a pending
    /// capacity change is written if the table allows it.
    pub(crate) fn send_encoder_updates(&mut self) -> Result<(), EncoderError> {
        if let Some(cap) = self.next_capacity {
            if cap < self.table.capacity && !self.table.can_evict_to(cap) {
                return Err(EncoderError::DynamicTableFull);
            }
            put_int(&mut self.out, 5, 0b001, cap);
            if !self.table.set_capacity(cap) {
                return Err(EncoderError::DynamicTableFull);
            }
            // RFC 9204 section 4.5.1.1 derives MaxEntries from the decoder's
            // SETTINGS_QPACK_MAX_TABLE_CAPACITY; neqo uses the capacity it
            // chose, the smaller of that setting and its own limit. The two
            // only differ when the server allows more than Firefox's 65536
            // bytes, and the encoded Required Insert Count then still
            // decodes correctly while fewer than MaxEntries entries are
            // unacknowledged. Kept as neqo does it.
            self.max_entries = cap / 32;
            self.next_capacity = None;
        }
        Ok(())
    }

    /// Takes the instructions written to the encoder stream.
    pub(crate) fn take_instructions(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Whether this encoder runs under Safari's [`InsertPolicy::Apple`]
    /// rather than real neqo's, for the few places that still need to know
    /// which browser they are encoding for (0-RTT remembered settings,
    /// dynamic-table `set_qpack_settings` timing).
    pub(crate) fn is_apple_policy(&self) -> bool {
        matches!(self.policy, InsertPolicy::Apple { .. })
    }

    pub(super) fn is_stream_blocker(&self, stream_id: u64) -> bool {
        self.unacked_header_blocks.get(&stream_id).is_some_and(|l| {
            l.iter()
                .flatten()
                .any(|index| *index >= self.table.acked_inserts_cnt)
        })
    }

    fn send_and_insert(&mut self, name: &[u8], value: &[u8]) -> Option<u64> {
        let size = (name.len() + value.len()) as u64 + ENTRY_OVERHEAD;
        if !self.table.insert_possible(size) {
            return None;
        }
        put_string(&mut self.out, 5, 0b01, name, self.huffman);
        put_string(&mut self.out, 7, 0, value, self.huffman);
        self.table.insert(name, value)
    }

    /// The oldest dynamic entry named `name`, if it may be referenced
    /// (Safari; real neqo's [`HeaderTable::lookup`] matches the newest
    /// instead, as part of a combined name+value scan).
    fn dynamic_name(&self, name: &[u8], can_block: bool) -> Option<u64> {
        self.table
            .dynamic
            .iter()
            .rev()
            .filter(|e| can_block || e.base < self.table.acked_inserts_cnt)
            .find(|e| e.name == name)
            .map(|e| e.base)
    }

    /// The dynamic entry holding `name` and `value`, if it may be
    /// referenced (Safari).
    fn dynamic_field(&self, name: &[u8], value: &[u8], can_block: bool) -> Option<u64> {
        self.table
            .dynamic
            .iter()
            .filter(|e| can_block || e.base < self.table.acked_inserts_cnt)
            .find(|e| e.name == name && e.value == value)
            .map(|e| e.base)
    }

    /// Whether `name`/`value` occurred in one of the last `window` field
    /// sections (Safari).
    fn seen(&self, name: &[u8], value: &[u8]) -> bool {
        let InsertPolicy::Apple { history, .. } = &self.policy else {
            debug_assert!(false, "seen() is Apple-only");
            return false;
        };
        history
            .iter()
            .flatten()
            .any(|(n, v)| n == name && v == value)
    }

    /// Whether `name` occurred in one of the last `window` field sections,
    /// with any value (Safari).
    fn name_seen(&self, name: &[u8]) -> bool {
        let InsertPolicy::Apple { history, .. } = &self.policy else {
            debug_assert!(false, "name_seen() is Apple-only");
            return false;
        };
        history.iter().flatten().any(|(n, _)| n == name)
    }

    /// Inserts `name`/`value` naming `name_ref` (or a literal name); `None`
    /// when the table has no room (Safari's insertion, distinct from real
    /// neqo's [`Self::send_and_insert`]: it may insert a name only, with an
    /// empty value).
    fn insert(&mut self, name: &[u8], value: &[u8], name_ref: Option<NameRef>) -> Option<u64> {
        let size = (name.len() + value.len()) as u64 + ENTRY_OVERHEAD;
        if !self.table.insert_possible(size) {
            return None;
        }
        match name_ref {
            Some(NameRef::Static(index)) => put_int(&mut self.out, 6, 0b11, index),
            Some(NameRef::Dynamic(index)) => {
                let relative = self.table.base - index - 1;
                put_int(&mut self.out, 6, 0b10, relative);
            }
            None => put_string(&mut self.out, 5, 0b01, name, self.huffman),
        }
        put_string(&mut self.out, 7, 0, value, self.huffman);
        self.table.insert(name, value)
    }

    /// The per-field-line encoding of real neqo's [`InsertPolicy::Neqo`]: a
    /// single combined name+value lookup, unconditional insert on a miss.
    fn encode_neqo_fields(
        &mut self,
        headers: &[(&[u8], &[u8])],
        can_track: bool,
        can_block: bool,
        encoder_blocked: &mut bool,
        encoded: &mut HeaderEncoder,
        ref_entries: &mut HashSet<u64>,
    ) {
        for (name, value) in headers {
            let found = if can_track {
                self.table.lookup(name, value, can_block)
            } else {
                static_find(name, value).map(|m| LookupResult {
                    index: m.index,
                    static_table: true,
                    value_matches: m.value_matches,
                })
            };
            if let Some(LookupResult {
                index,
                static_table,
                value_matches,
            }) = found
            {
                if value_matches {
                    if static_table {
                        encoded.encode_indexed_static(index);
                    } else {
                        encoded.encode_indexed_dynamic(index);
                    }
                } else {
                    encoded.encode_literal_with_name_ref(static_table, index, value);
                }
                if !static_table && ref_entries.insert(index) {
                    self.table.add_ref(index);
                }
            } else if can_block && !*encoder_blocked {
                if let Some(index) = self.send_and_insert(name, value) {
                    encoded.encode_indexed_dynamic(index);
                    ref_entries.insert(index);
                    self.table.add_ref(index);
                } else {
                    // Once an insert fails, the rest are literals.
                    *encoder_blocked = true;
                    encoded.encode_literal_with_name_literal(name, value);
                }
            } else {
                encoded.encode_literal_with_name_literal(name, value);
            }
        }
    }

    /// The per-field-line encoding of Safari's [`InsertPolicy::Apple`]: a
    /// field is inserted only once seen before (within the history window),
    /// `:path`/`content-length` are never inserted, and a name whose value
    /// keeps changing may get a name-only entry to name later literals.
    fn encode_apple_fields(
        &mut self,
        headers: &[(&[u8], &[u8])],
        can_block: bool,
        encoder_blocked: &mut bool,
        encoded: &mut HeaderEncoder,
        ref_entries: &mut HashSet<u64>,
    ) {
        for (name, value) in headers {
            let statik = static_find(name, value);
            if let Some(m) = statik.filter(|m| m.value_matches) {
                encoded.encode_indexed_static(m.index);
                continue;
            }
            if let Some(index) = self.dynamic_field(name, value, can_block) {
                encoded.encode_indexed_dynamic(index);
                if ref_entries.insert(index) {
                    self.table.add_ref(index);
                }
                continue;
            }
            let name_ref = match statik {
                Some(m) => Some(NameRef::Static(m.index)),
                None => self.dynamic_name(name, can_block).map(NameRef::Dynamic),
            };
            let insertable = !matches!(&name[..], b":path" | b"content-length");
            let name_ref = if insertable && can_block && !*encoder_blocked && self.seen(name, value)
            {
                match self.insert(name, value, name_ref) {
                    Some(index) => {
                        encoded.encode_indexed_dynamic(index);
                        if ref_entries.insert(index) {
                            self.table.add_ref(index);
                        }
                        continue;
                    }
                    None => {
                        *encoder_blocked = true;
                        name_ref
                    }
                }
            } else {
                name_ref
            };
            let name_ref = match name_ref {
                None if insertable && can_block && !*encoder_blocked && self.name_seen(name) => {
                    match self.insert(name, b"", None) {
                        Some(index) => Some(NameRef::Dynamic(index)),
                        None => {
                            *encoder_blocked = true;
                            None
                        }
                    }
                }
                name_ref => name_ref,
            };
            match name_ref {
                Some(NameRef::Static(index)) => {
                    encoded.encode_literal_with_name_ref(true, index, value)
                }
                Some(NameRef::Dynamic(index)) => {
                    encoded.encode_literal_with_name_ref(false, index, value);
                    if ref_entries.insert(index) {
                        self.table.add_ref(index);
                    }
                }
                None => encoded.encode_literal_with_name_literal(name, value),
            }
        }
    }

    /// `encode_header_block`: appends the field section to `out`, per
    /// [`Self::encode_neqo_fields`]/[`Self::encode_apple_fields`].
    pub(crate) fn encode_header_block(
        &mut self,
        headers: &[(&[u8], &[u8])],
        stream_id: u64,
        out: &mut Vec<u8>,
    ) {
        let mut encoder_blocked = self.send_encoder_updates().is_err();
        let mut encoded = HeaderEncoder {
            buf: Vec::new(),
            base: self.table.base,
            huffman: self.huffman,
            max_entries: self.max_entries,
            max_dynamic_index_ref: None,
        };

        let stream_was_blocking = self.is_stream_blocker(stream_id);
        let can_track = stream_was_blocking
            || self.unacked_header_blocks.contains_key(&stream_id)
            || self.unacked_header_blocks.len() < self.max_tracked_streams;
        let can_block = stream_was_blocking
            || (can_track && self.blocked_stream_cnt < self.max_blocked_streams);

        let mut ref_entries = HashSet::new();
        if matches!(self.policy, InsertPolicy::Apple { .. }) {
            self.encode_apple_fields(
                headers,
                can_block,
                &mut encoder_blocked,
                &mut encoded,
                &mut ref_entries,
            );
        } else {
            self.encode_neqo_fields(
                headers,
                can_track,
                can_block,
                &mut encoder_blocked,
                &mut encoded,
                &mut ref_entries,
            );
        }

        if !stream_was_blocking
            && ref_entries
                .iter()
                .max()
                .is_some_and(|max_ref| *max_ref >= self.table.acked_inserts_cnt)
        {
            debug_assert!(self.blocked_stream_cnt <= self.max_blocked_streams);
            self.blocked_stream_cnt += 1;
        }
        if !ref_entries.is_empty() {
            self.unacked_header_blocks
                .entry(stream_id)
                .or_default()
                .push_front(ref_entries);
        }

        if let InsertPolicy::Apple { history, window } = &mut self.policy {
            if *window > 0 {
                // Only fields that could ever be inserted are worth keeping: `seen`/`name_seen`
                // only gate the `insertable` branch above, so a field excluded from it (`:path`,
                // `content-length`) is never looked up and copying it here would be wasted work.
                let insertable: FieldLines = headers
                    .iter()
                    .filter(|(name, _)| !matches!(*name, b":path" | b"content-length"))
                    .map(|(name, value)| (name.to_vec(), value.to_vec()))
                    .collect();
                history.push_back(insertable);
                if history.len() > *window {
                    history.pop_front();
                }
            }
            encoded.finish_zero_base(out);
        } else {
            encoded.finish(out);
        }
    }

    fn recalculate_blocked_streams(&mut self) {
        let acked = self.table.acked_inserts_cnt;
        self.blocked_stream_cnt = self
            .unacked_header_blocks
            .values()
            .filter(|l| l.iter().flatten().any(|e| *e >= acked))
            .count() as u16;
    }

    fn insert_count_instruction(&mut self, increment: u64) -> Result<(), EncoderError> {
        self.table.increment_acked(increment)?;
        self.recalculate_blocked_streams();
        Ok(())
    }

    /// Insert Count Increment from the peer's decoder stream.
    pub(crate) fn on_insert_count_increment(&mut self, increment: u64) -> Result<(), EncoderError> {
        if increment == 0 {
            return Err(EncoderError::DecoderStream("Invalid increment value 0."));
        }
        self.insert_count_instruction(increment)
    }

    /// Section Acknowledgment from the peer's decoder stream.
    pub(crate) fn on_header_ack(&mut self, stream_id: u64) -> Result<(), EncoderError> {
        let Some(hb_list) = self.unacked_header_blocks.get_mut(&stream_id) else {
            return Err(EncoderError::DecoderStream(
                "Section Acknowledgment for a stream without unacknowledged sections.",
            ));
        };
        let mut new_acked = self.table.acked_inserts_cnt;
        let refs = hb_list.pop_back().unwrap_or_default();
        if hb_list.is_empty() {
            self.unacked_header_blocks.remove(&stream_id);
        }
        for index in refs {
            self.table.remove_ref(index);
            if index >= new_acked {
                new_acked = index + 1;
            }
        }
        if new_acked > self.table.acked_inserts_cnt {
            self.insert_count_instruction(new_acked - self.table.acked_inserts_cnt)?;
        }
        Ok(())
    }

    /// Stream Cancellation from the peer's decoder stream.
    pub(crate) fn on_stream_cancellation(&mut self, stream_id: u64) {
        let mut was_blocker = false;
        if let Some(mut hb_list) = self.unacked_header_blocks.remove(&stream_id) {
            while let Some(refs) = hb_list.pop_front() {
                for index in refs {
                    self.table.remove_ref(index);
                    was_blocker = was_blocker || index >= self.table.acked_inserts_cnt;
                }
            }
        }
        if was_blocker {
            self.blocked_stream_cnt = self.blocked_stream_cnt.saturating_sub(1);
        }
    }
}
