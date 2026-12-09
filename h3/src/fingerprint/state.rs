// Parts of this file (the handling of the server's settings and the
// PRIORITY_UPDATE decision) are ported from quiche
// (https://github.com/google/quiche), revision
// 2c4a124642f095f995cd2e9e2fe10decc08df662:
// quiche/quic/core/http/quic_spdy_session.cc and quic_spdy_stream.cc.
//
// Copyright (c) 2013 and 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in licenses/quiche-LICENSE at the root of this repository.
//
// Other parts are ported from neqo (https://github.com/mozilla/neqo), v0.30.1,
// commit e2a2a7459b8b51778b50209251a61fc5ca020893:
// neqo-http3/src/connection.rs.
//
// Copyright (c) 2019 Mozilla Foundation.
// Licensed under the Apache License, Version 2.0 <licenses/neqo-LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <licenses/neqo-LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option; used here under the MIT license.

//! Connection state of a fingerprinted client.
//!
//! [`State`] holds what request streams need as well: the QPACK encoder and
//! decoder, the bytes waiting for the control and QPACK streams, and the
//! server's settings. It lives in the connection's `SharedState`.
//! [`UniStreams`] holds the client's unidirectional streams; `SendRequest`
//! and the connection driver share it and write the waiting bytes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};

use crate::error::{
    internal_error::{ErrorOrigin, InternalConnectionError},
    Code,
};
use crate::proto::frame::Settings;
use crate::quic::{SendStream, StreamErrorIncoming};
use crate::shared_state::{ConnectionState, SharedState};
use crate::stream::WriteBuf;

use super::chromium::ChromiumEncoder;
use super::decoder::{Decoded, Decoder, DecoderError};
use super::neqo::NeqoEncoder;
use super::priority::Priority;
use super::wire::{self, Rng};
use super::{
    setting, ClientFingerprint, ConnectionClose, EncoderError, FieldLines, GreaseFrame, GreaseId,
    GreaseValue, Huffman, PeerSettings, QpackEncoder, StreamTypeTiming, UniStream,
};

/// Locks `mutex`; a panic elsewhere does not make the state unusable.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
enum Encoder {
    Static(Huffman),
    Chromium(Box<ChromiumEncoder>),
    /// Real neqo (Firefox) or Safari, whose only difference is
    /// [`neqo::InsertPolicy`](super::neqo::InsertPolicy).
    Neqo(Box<NeqoEncoder>),
}

/// Bytes waiting for a QPACK stream, and whether its type went out.
#[derive(Debug)]
struct Outgoing {
    stream_type: u64,
    type_queued: bool,
    bytes: Vec<u8>,
}

impl Outgoing {
    fn new(stream_type: u64) -> Self {
        Self {
            stream_type,
            type_queued: false,
            bytes: Vec::new(),
        }
    }

    fn queue_type(&mut self) {
        if !self.type_queued {
            wire::put_varint(&mut self.bytes, self.stream_type);
            self.type_queued = true;
        }
    }

    /// Queues instructions, preceded by the stream type if it has not been
    /// queued yet.
    fn push(&mut self, instructions: Vec<u8>) {
        if !instructions.is_empty() {
            self.queue_type();
            self.bytes.extend_from_slice(&instructions);
        }
    }
}

/// See the [module documentation](self).
#[derive(Debug)]
pub(crate) struct State {
    fingerprint: ClientFingerprint,
    rng: Rng,
    encoder: Encoder,
    decoder: Decoder,
    control: Vec<u8>,
    encoder_stream: Outgoing,
    decoder_stream: Outgoing,
    /// Unparsed bytes of the server's decoder stream.
    peer_decoder_input: Vec<u8>,
    zero_rtt_settings: Option<PeerSettings>,
    peer_settings: Option<PeerSettings>,
    /// Request streams whose field section waits for dynamic table inserts.
    blocked: HashMap<u64, Waker>,
    /// Requests between encoding their field section and handing its
    /// HEADERS frame to QUIC, for a client that sends encoder instructions
    /// after the HEADERS frame; the encoder stream waits for them.
    encoder_held: usize,
    /// Tasks waiting for the server's SETTINGS frame.
    settings_waiters: Vec<Waker>,
    /// Set by [`Self::close`]; checked by [`Self::poll_decode`] and
    /// [`Self::wait_for_settings`] under the same lock they park a waker in,
    /// so a task can never park after the one and only [`Self::close`] call
    /// has already drained `blocked`/`settings_waiters` (a lost wakeup: the
    /// unlocked pattern this replaced could park a waker after `close` had
    /// already run, and nothing would ever wake it again).
    closed: bool,
}

impl State {
    /// A client that has not written anything yet. `zero_rtt_settings` are
    /// the server settings remembered for 0-RTT (RFC 9114 section 7.2.4.2);
    /// remembered settings the QPACK encoder cannot use are ignored.
    ///
    /// Fails with `H3_SETTINGS_ERROR` for a fingerprint that cannot be sent.
    pub(crate) fn new(
        fingerprint: ClientFingerprint,
        zero_rtt_settings: Option<PeerSettings>,
    ) -> Result<Self, InternalConnectionError> {
        validate(&fingerprint).map_err(|message| {
            InternalConnectionError::new(
                Code::H3_SETTINGS_ERROR,
                format!("invalid client fingerprint: {}", message),
            )
        })?;
        let decoder = Decoder::new(
            fingerprint.qpack.decoder,
            fingerprint
                .setting(setting::QPACK_MAX_TABLE_CAPACITY)
                .unwrap_or(0),
            fingerprint
                .setting(setting::QPACK_BLOCKED_STREAMS)
                .unwrap_or(0),
        );
        let mut state = Self {
            rng: Rng::new(fingerprint.rng_seed),
            encoder: new_encoder(&fingerprint.qpack.encoder),
            decoder,
            control: Vec::new(),
            encoder_stream: Outgoing::new(wire::STREAM_TYPE_ENCODER),
            decoder_stream: Outgoing::new(wire::STREAM_TYPE_DECODER),
            peer_decoder_input: Vec::new(),
            zero_rtt_settings: None,
            peer_settings: None,
            blocked: HashMap::new(),
            encoder_held: 0,
            settings_waiters: Vec::new(),
            closed: false,
            fingerprint,
        };

        if let Some(settings) = zero_rtt_settings {
            // quiche and neqo apply remembered settings as received ones.
            let applied = match &mut state.encoder {
                Encoder::Static(_) => Ok(()),
                Encoder::Chromium(encoder) => settings
                    .entries
                    .iter()
                    .try_for_each(|&(id, value)| encoder.on_setting(id, value)),
                // Safari sends no request in 0-RTT and sets the table
                // capacity only once the server's SETTINGS arrive.
                Encoder::Neqo(encoder) if encoder.is_apple_policy() => Ok(()),
                Encoder::Neqo(encoder) => encoder.set_qpack_settings(
                    settings.get(setting::QPACK_MAX_TABLE_CAPACITY).unwrap_or(0),
                    settings.get(setting::QPACK_BLOCKED_STREAMS).unwrap_or(0),
                ),
            };
            match applied {
                Ok(()) => state.zero_rtt_settings = Some(settings),
                // The connection goes on as without remembered settings.
                Err(_) => state.encoder = new_encoder(&state.fingerprint.qpack.encoder),
            }
        }
        Ok(state)
    }

    /// The order in which the unidirectional streams are opened and first
    /// written.
    pub(crate) fn open_order(&self) -> [UniStream; 3] {
        self.fingerprint.streams.open_order
    }

    /// Whether a request's encoder-stream instructions go to QUIC before its
    /// HEADERS frame.
    pub(crate) fn encoder_before_headers(&self) -> bool {
        self.fingerprint.streams.encoder_before_headers
    }

    /// The order of the request pseudo-header fields.
    pub(crate) fn pseudo_order(&self) -> &[super::PseudoHeader] {
        &self.fingerprint.pseudo_order
    }

    /// How the client ends a connection when its last `SendRequest` is
    /// dropped (`shutdown` false) or when it shuts down.
    pub(crate) fn connection_close(&self, shutdown: bool) -> ConnectionClose {
        match shutdown {
            false => self.fingerprint.close_on_drop.clone(),
            true => self.fingerprint.close_on_shutdown.clone(),
        }
    }

    /// The limit on a received field section: the advertised
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`, unlimited when not advertised.
    pub(crate) fn max_field_section_size(&self) -> u64 {
        self.fingerprint
            .setting(setting::MAX_FIELD_SECTION_SIZE)
            .unwrap_or(u64::MAX)
    }

    /// Queues what the client sends when the connection starts: the control
    /// stream with SETTINGS and the reserved frame, and the types of the
    /// QPACK streams that announce themselves at once.
    pub(crate) fn start(&mut self) -> Result<(), InternalConnectionError> {
        wire::put_varint(&mut self.control, wire::STREAM_TYPE_CONTROL);
        let settings = wire::settings_frame(
            &self.fingerprint.settings,
            self.fingerprint.grease_setting.as_ref(),
            &mut self.rng,
        );
        self.control.extend_from_slice(&settings);
        if let Some(grease) = &self.fingerprint.grease_frame {
            let frame = wire::grease_frame(grease, &mut self.rng);
            self.control.extend_from_slice(&frame);
        }
        if self.fingerprint.streams.encoder_type == StreamTypeTiming::Immediately {
            self.encoder_stream.queue_type();
        }
        if self.fingerprint.streams.decoder_type == StreamTypeTiming::Immediately {
            self.decoder_stream.queue_type();
        }
        self.collect_encoder_instructions()
    }

    /// Moves pending encoder-stream instructions to the stream's queue.
    fn collect_encoder_instructions(&mut self) -> Result<(), InternalConnectionError> {
        let instructions = match &mut self.encoder {
            Encoder::Static(_) => Vec::new(),
            Encoder::Chromium(encoder) => encoder.take_instructions(),
            Encoder::Neqo(encoder) => {
                // neqo writes a pending capacity change whenever it sends;
                // Safari's the same, once the server's SETTINGS have set it.
                encoder.send_encoder_updates().map_err(|_| {
                    InternalConnectionError::new(
                        Code::H3_INTERNAL_ERROR,
                        "QPACK dynamic table cannot shrink to the new capacity".to_string(),
                    )
                })?;
                encoder.take_instructions()
            }
        };
        self.encoder_stream.push(instructions);
        Ok(())
    }

    /// The server's SETTINGS frame.
    pub(crate) fn on_peer_settings(
        &mut self,
        settings: &Settings,
    ) -> Result<(), InternalConnectionError> {
        let received = PeerSettings {
            entries: settings.iter().collect(),
        };
        match &mut self.encoder {
            Encoder::Static(_) => {}
            Encoder::Chromium(encoder) => {
                // QuicSpdySession::OnSetting
                for (id, value) in &received.entries {
                    if *id == setting::MAX_FIELD_SECTION_SIZE {
                        let remembered = self
                            .zero_rtt_settings
                            .as_ref()
                            .and_then(|s| s.get(setting::MAX_FIELD_SECTION_SIZE));
                        if remembered.is_some_and(|remembered| remembered > *value) {
                            return Err(settings_error(EncoderError::SettingsMismatch));
                        }
                    }
                    encoder.on_setting(*id, *value).map_err(settings_error)?;
                }
            }
            Encoder::Neqo(_) => {
                // Http3Connection::handle_settings, with neqo's defaults for
                // absent settings. Settings may grow from the remembered
                // ones, except a table capacity already in use; applying
                // unchanged QPACK settings again changes nothing. Safari's
                // encoder is handled alike.
                let get = |s: &PeerSettings, id: u64| match (s.get(id), id) {
                    (Some(value), _) => value,
                    (None, setting::MAX_FIELD_SECTION_SIZE) => 1 << 62,
                    (None, _) => 0,
                };
                if let Some(remembered) = &self.zero_rtt_settings {
                    for id in [
                        setting::MAX_FIELD_SECTION_SIZE,
                        setting::QPACK_MAX_TABLE_CAPACITY,
                        setting::QPACK_BLOCKED_STREAMS,
                    ] {
                        let (old, new) = (get(remembered, id), get(&received, id));
                        if old > new {
                            return Err(settings_error(EncoderError::SettingsMismatch));
                        }
                        if id == setting::QPACK_MAX_TABLE_CAPACITY && old != 0 && old != new {
                            return Err(InternalConnectionError::new(
                                Code::QPACK_DECODER_STREAM_ERROR,
                                "QPACK table capacity differs from the 0-RTT one".to_string(),
                            ));
                        }
                    }
                }
                let capacity = get(&received, setting::QPACK_MAX_TABLE_CAPACITY);
                let blocked = get(&received, setting::QPACK_BLOCKED_STREAMS);
                match &mut self.encoder {
                    Encoder::Neqo(encoder) => encoder.set_qpack_settings(capacity, blocked),
                    _ => Ok(()),
                }
                .map_err(settings_error)?;
            }
        }
        self.peer_settings = Some(received);
        for waker in self.settings_waiters.drain(..) {
            waker.wake();
        }
        if matches!(self.encoder, Encoder::Neqo(_)) {
            self.collect_encoder_instructions()?;
        }
        Ok(())
    }

    /// Wakes `waker` when the server's settings arrive or the connection
    /// fails. `false` if the connection is already closed: nothing will wake
    /// this call, since [`Self::close`] only drains and wakes the tasks
    /// parked at the time it runs.
    pub(crate) fn wait_for_settings(&mut self, waker: &Waker) -> bool {
        if self.closed {
            return false;
        }
        if !self.settings_waiters.iter().any(|w| w.will_wake(waker)) {
            self.settings_waiters.push(waker.clone());
        }
        true
    }

    /// The server's settings, once its SETTINGS frame arrived.
    pub(crate) fn peer_settings(&self) -> Option<PeerSettings> {
        self.peer_settings.clone()
    }

    /// Encodes the field section of a request on `stream_id` and returns
    /// the HEADERS frame that carries it. Its encoder-stream instructions
    /// and, if configured, a PRIORITY_UPDATE frame are queued for their
    /// streams.
    ///
    /// Until [`Self::section_done`] is called for the request, the encoder
    /// stream sends nothing if the client sends encoder instructions after
    /// the HEADERS frame; instructions of several requests keep the order in
    /// which they were encoded.
    pub(crate) fn encode_request(&mut self, stream_id: u64, lines: &[(&[u8], &[u8])]) -> Bytes {
        if let Some(style) = self.fingerprint.priority_update {
            // QuicSpdyStream::MaybeSendPriorityUpdateFrame, neqo's initial
            // priority update: a priority other than the default goes out.
            let values: Vec<&[u8]> = lines
                .iter()
                .filter(|(name, _)| *name == b"priority")
                .map(|(_, value)| *value)
                .collect();
            if !values.is_empty() {
                let value = values.join(&b","[..]);
                if let Some(priority) = Priority::parse(&value) {
                    if priority != Priority::DEFAULT {
                        let value = priority.serialize(style);
                        let frame = wire::priority_update_frame(stream_id, &value);
                        self.control.extend_from_slice(&frame);
                    }
                }
            }
        }
        // The field section follows room for the longest frame header; the
        // header is written in front of it and the rest of the room cut off.
        const HEADER_ROOM: usize = 9;
        let mut frame = vec![0; HEADER_ROOM];
        let instructions = match &mut self.encoder {
            Encoder::Static(huffman) => {
                wire::static_section(&mut frame, lines, *huffman);
                Vec::new()
            }
            Encoder::Chromium(encoder) => {
                let buffered = self.encoder_stream.bytes.len();
                encoder.encode_header_list(stream_id, lines, buffered, &mut frame);
                encoder.take_instructions()
            }
            Encoder::Neqo(encoder) => {
                encoder.encode_header_block(lines, stream_id, &mut frame);
                encoder.take_instructions()
            }
        };
        self.encoder_stream.push(instructions);
        if !self.fingerprint.streams.encoder_before_headers {
            self.encoder_held += 1;
        }
        let mut header = Vec::with_capacity(HEADER_ROOM);
        wire::put_varint(&mut header, wire::FRAME_HEADERS);
        wire::put_varint(&mut header, (frame.len() - HEADER_ROOM) as u64);
        let start = HEADER_ROOM - header.len();
        frame[start..HEADER_ROOM].copy_from_slice(&header);
        Bytes::from(frame).slice(start..)
    }

    /// The HEADERS frame of a request [`Self::encode_request`] encoded was
    /// handed to QUIC (`sent`), or will never be. An unsent field section is
    /// forgotten as if the server had cancelled the stream, so that the
    /// entries it references are no longer pinned and it no longer counts
    /// as a blocked stream.
    pub(crate) fn section_done(&mut self, stream_id: u64, sent: bool) {
        if !self.fingerprint.streams.encoder_before_headers {
            self.encoder_held -= 1;
        }
        if !sent {
            match &mut self.encoder {
                Encoder::Static(_) => {}
                Encoder::Chromium(encoder) => encoder.on_stream_cancellation(stream_id),
                Encoder::Neqo(encoder) => encoder.on_stream_cancellation(stream_id),
            }
        }
    }

    /// Encodes a trailer section with the static table only, so it never
    /// waits for encoder-stream data (browsers do not send trailers).
    pub(crate) fn encode_trailers(&self, lines: &[(&[u8], &[u8])]) -> Vec<u8> {
        let huffman = match self.fingerprint.qpack.encoder {
            QpackEncoder::Static { huffman }
            | QpackEncoder::Chromium { huffman, .. }
            | QpackEncoder::Neqo { huffman, .. }
            | QpackEncoder::Apple { huffman, .. } => huffman,
        };
        let mut section = Vec::new();
        wire::static_section(&mut section, lines, huffman);
        section
    }

    /// Decodes a field section received on `stream_id`, waiting for the
    /// dynamic table entries it references.
    pub(crate) fn poll_decode(
        &mut self,
        stream_id: u64,
        section: &[u8],
        cx: &mut Context<'_>,
    ) -> Poll<Result<FieldLines, InternalConnectionError>> {
        if self.closed {
            // The real connection error was already recorded elsewhere (see
            // `Self::close`'s caller); this is only reported so the caller
            // does not park a waker that will never be woken again.
            return Poll::Ready(Err(InternalConnectionError::new(
                Code::H3_NO_ERROR,
                "the connection is closing".to_string(),
            )));
        }
        match self.decoder.decode(stream_id, section) {
            Ok(Decoded::Fields(fields)) => {
                self.blocked.remove(&stream_id);
                Poll::Ready(Ok(fields))
            }
            Ok(Decoded::Blocked(_)) => {
                self.blocked.insert(stream_id, cx.waker().clone());
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(decoder_error(error))),
        }
    }

    /// Data from the server's encoder stream.
    pub(crate) fn on_encoder_stream_data(
        &mut self,
        data: &[u8],
    ) -> Result<(), InternalConnectionError> {
        self.decoder
            .on_encoder_stream_data(data)
            .map_err(decoder_error)?;
        for stream_id in self.decoder.take_unblocked() {
            if let Some(waker) = self.blocked.remove(&stream_id) {
                waker.wake();
            }
        }
        Ok(())
    }

    /// Data from the server's decoder stream.
    pub(crate) fn on_decoder_stream_data(
        &mut self,
        data: &[u8],
    ) -> Result<(), InternalConnectionError> {
        self.peer_decoder_input.extend_from_slice(data);
        let input = std::mem::take(&mut self.peer_decoder_input);
        let mut buf = input.as_slice();
        let error = |message: &str| {
            InternalConnectionError::new(Code::QPACK_DECODER_STREAM_ERROR, message.to_string())
        };
        while let Some(&first) = buf.first() {
            let before = buf;
            let prefix = if first & 0x80 != 0 { 7 } else { 6 };
            let Some((_, value)) =
                wire::get_int(&mut buf, prefix).map_err(|_| error("malformed instruction"))?
            else {
                self.peer_decoder_input = before.to_vec();
                break;
            };
            let result = if first & 0x80 != 0 {
                // Section Acknowledgment
                match &mut self.encoder {
                    Encoder::Static(_) => Err(EncoderError::DecoderStream(
                        "Section Acknowledgment without dynamic table references.",
                    )),
                    Encoder::Chromium(encoder) => encoder.on_header_acknowledgement(value),
                    Encoder::Neqo(encoder) => encoder.on_header_ack(value),
                }
            } else if first & 0x40 != 0 {
                // Stream Cancellation
                match &mut self.encoder {
                    Encoder::Static(_) => {}
                    Encoder::Chromium(encoder) => encoder.on_stream_cancellation(value),
                    Encoder::Neqo(encoder) => encoder.on_stream_cancellation(value),
                }
                Ok(())
            } else {
                // Insert Count Increment
                match &mut self.encoder {
                    Encoder::Static(_) => Err(EncoderError::DecoderStream(
                        "Insert Count Increment without dynamic table entries.",
                    )),
                    Encoder::Chromium(encoder) => encoder.on_insert_count_increment(value),
                    Encoder::Neqo(encoder) => encoder.on_insert_count_increment(value),
                }
            };
            result.map_err(|e| match e {
                EncoderError::DecoderStream(message) => error(message),
                _ => error("invalid instruction"),
            })?;
        }
        Ok(())
    }

    /// A request stream was abandoned before the end of its response.
    pub(crate) fn cancel_stream(&mut self, stream_id: u64) {
        self.decoder.cancel_stream(stream_id);
        self.decoder.forget_stream(stream_id);
        self.blocked.remove(&stream_id);
    }

    /// Queues a GOAWAY frame on the control stream.
    pub(crate) fn goaway(&mut self, id: u64) {
        let frame = wire::goaway_frame(id);
        self.control.extend_from_slice(&frame);
    }

    /// Marks the connection closed and wakes every request stream waiting
    /// for dynamic table entries or the server's settings, so each notices
    /// the connection error. Later calls to [`Self::poll_decode`] and
    /// [`Self::wait_for_settings`] see `closed` instead of parking, under
    /// the same lock this holds: nothing parked after this point would ever
    /// be drained again.
    pub(crate) fn close(&mut self) {
        self.closed = true;
        for (_, waker) in self.blocked.drain() {
            waker.wake();
        }
        for waker in self.settings_waiters.drain(..) {
            waker.wake();
        }
    }

    /// Whether bytes wait for `stream`.
    pub(crate) fn has_pending(&self, stream: UniStream) -> bool {
        match stream {
            UniStream::Control => !self.control.is_empty(),
            UniStream::QpackEncoder => {
                self.encoder_held == 0 && !self.encoder_stream.bytes.is_empty()
            }
            UniStream::QpackDecoder => {
                !self.decoder_stream.bytes.is_empty() || self.decoder.has_instructions()
            }
        }
    }

    /// Takes the bytes waiting for `stream`. Decoder instructions are
    /// completed at this point, as neqo does when it writes.
    pub(crate) fn take(&mut self, stream: UniStream) -> Vec<u8> {
        match stream {
            UniStream::Control => std::mem::take(&mut self.control),
            UniStream::QpackEncoder if self.encoder_held > 0 => Vec::new(),
            UniStream::QpackEncoder => std::mem::take(&mut self.encoder_stream.bytes),
            UniStream::QpackDecoder => {
                let instructions = self.decoder.take_instructions();
                self.decoder_stream.push(instructions);
                std::mem::take(&mut self.decoder_stream.bytes)
            }
        }
    }
}

/// A QPACK encoder as `config` describes it, with an empty table.
fn new_encoder(config: &QpackEncoder) -> Encoder {
    match *config {
        QpackEncoder::Static { huffman } => Encoder::Static(huffman),
        QpackEncoder::Chromium {
            max_table_capacity,
            huffman,
            cookie_crumbling,
        } => Encoder::Chromium(Box::new(ChromiumEncoder::new(
            max_table_capacity,
            huffman,
            cookie_crumbling,
        ))),
        QpackEncoder::Neqo {
            max_table_capacity,
            huffman,
            max_tracked_streams,
        } => Encoder::Neqo(Box::new(NeqoEncoder::new(
            max_table_capacity,
            huffman,
            max_tracked_streams,
        ))),
        QpackEncoder::Apple {
            max_table_capacity,
            huffman,
            window,
        } => Encoder::Neqo(Box::new(NeqoEncoder::apple(
            max_table_capacity,
            huffman,
            window,
        ))),
    }
}

/// Checks that the fingerprint's SETTINGS and reserved frame can be sent:
/// every number fits a QUIC varint, and no setting identifier occurs twice
/// or is one of those reserved for HTTP/2 settings (RFC 9114 section
/// 7.2.4.1).
fn validate(fingerprint: &ClientFingerprint) -> Result<(), &'static str> {
    const VARINT_MAX: u64 = (1 << 62) - 1;
    let mut ids = std::collections::HashSet::new();
    let mut check_id = |id: u64| {
        if id > VARINT_MAX {
            Err("setting identifier beyond the varint range")
        } else if matches!(id, 0x00 | 0x02..=0x05) {
            Err("setting identifier reserved for HTTP/2")
        } else if !ids.insert(id) {
            Err("setting identifier occurs twice")
        } else {
            Ok(())
        }
    };
    let check_value = |value: u64| match value {
        0..=VARINT_MAX => Ok(()),
        _ => Err("setting value beyond the varint range"),
    };
    for &(id, value) in &fingerprint.settings {
        check_id(id)?;
        check_value(value)?;
    }
    if let Some(grease) = &fingerprint.grease_setting {
        if let GreaseId::Fixed(id) = grease.id {
            check_id(id)?;
        }
        if let GreaseValue::Fixed(value) = grease.value {
            check_value(value)?;
        }
    }
    if let Some(GreaseFrame::Fixed { frame_type, .. }) = fingerprint.grease_frame {
        if frame_type > VARINT_MAX {
            return Err("reserved frame type beyond the varint range");
        }
    }
    Ok(())
}

fn settings_error(error: EncoderError) -> InternalConnectionError {
    let message = match error {
        EncoderError::SettingsMismatch => "SETTINGS contradict the ones remembered for 0-RTT",
        _ => "invalid QPACK settings",
    };
    InternalConnectionError::new(Code::H3_SETTINGS_ERROR, message.to_string())
}

fn decoder_error(error: DecoderError) -> InternalConnectionError {
    match error {
        DecoderError::EncoderStream(message) => {
            InternalConnectionError::new(Code::QPACK_ENCODER_STREAM_ERROR, message.to_string())
        }
        DecoderError::Decompression(message) => {
            InternalConnectionError::new(Code::QPACK_DECOMPRESSION_FAILED, message.to_string())
        }
    }
}

/// A request whose field section is encoded ([`State::encode_request`])
/// and whose HEADERS frame is not yet with QUIC. Dropped without
/// [`Self::sent`], because writing the frame failed or the request was
/// abandoned, it makes the encoder forget the field section.
pub(crate) struct PendingSection {
    conn_state: Arc<SharedState>,
    stream_id: u64,
    sent: bool,
}

impl PendingSection {
    pub(crate) fn new(conn_state: Arc<SharedState>, stream_id: u64) -> Self {
        Self {
            conn_state,
            stream_id,
            sent: false,
        }
    }

    /// The HEADERS frame is with QUIC.
    pub(crate) fn sent(mut self) {
        self.sent = true;
    }
}

impl Drop for PendingSection {
    fn drop(&mut self) {
        if let Some(state) = self.conn_state.fingerprint() {
            lock(state).section_done(self.stream_id, self.sent);
        }
        if !self.sent {
            // The connection driver writes what the request did not.
            self.conn_state.waker().wake();
        }
    }
}

/// Sends a QPACK Stream Cancellation (RFC 9204 section 4.4.2) for a request
/// dropped before the end of its response, as quiche and neqo do for
/// requests abandoned early.
pub(crate) struct CancelOnDrop {
    conn_state: Arc<SharedState>,
    stream_id: u64,
    armed: bool,
}

impl CancelOnDrop {
    pub(crate) fn new(conn_state: Arc<SharedState>, stream_id: u64) -> Self {
        Self {
            conn_state,
            stream_id,
            armed: true,
        }
    }

    /// The response ended; there is nothing to cancel.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    /// Whether the stream is still cancelled when dropped.
    pub(crate) fn armed(&self) -> bool {
        self.armed
    }

    /// Cancels the stream now unless its response ended.
    pub(crate) fn cancel(&mut self) {
        if !std::mem::replace(&mut self.armed, false) {
            return;
        }
        if let Some(state) = self.conn_state.fingerprint() {
            lock(state).cancel_stream(self.stream_id);
            // The connection driver writes the decoder stream.
            self.conn_state.waker().wake();
        }
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// The client's unidirectional streams.
pub(crate) struct UniStreams<S> {
    control: S,
    encoder: S,
    decoder: S,
}

/// [`UniStreams`] shared by `SendRequest` and the connection driver.
pub(crate) type SharedUniStreams<S> = Arc<Mutex<UniStreams<S>>>;

/// The two pieces of state a fingerprinted client's connection carries,
/// always together: the QPACK/settings [`State`] shared with `SharedState`
/// (reachable independently of `S`, from code that only ever sees
/// `&SharedState`, such as generic connection-error handling shared with the
/// server), and its unidirectional streams, which need the connection's own
/// `SendStream` type `S`.
///
/// `ConnectionInner` and `SendRequest` each hold an `Option<Fingerprinted<S>>`
/// of their own, built once (from `SharedState::fingerprint_arc` and the
/// opened streams) where both are already known to exist together. Holding
/// one half without the other is then a type error instead of a runtime
/// `.expect()`: every method that needs the streams gets the state for free,
/// and vice versa.
pub(crate) struct Fingerprinted<S> {
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) uni: SharedUniStreams<S>,
}

impl<S> Clone for Fingerprinted<S> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            uni: self.uni.clone(),
        }
    }
}

/// A unidirectional stream could not be written.
pub(crate) struct FlushError {
    pub(crate) stream: UniStream,
    pub(crate) error: StreamErrorIncoming,
}

impl From<FlushError> for ErrorOrigin {
    fn from(FlushError { stream, error }: FlushError) -> Self {
        // RFC 9114 section 6.2.1 and RFC 9204 section 4.2: losing the control
        // or a QPACK stream is a connection error of type
        // H3_CLOSED_CRITICAL_STREAM.
        let lost = |message| {
            ErrorOrigin::Internal(InternalConnectionError::new(
                Code::H3_CLOSED_CRITICAL_STREAM,
                message,
            ))
        };
        match error {
            StreamErrorIncoming::ConnectionErrorIncoming { connection_error } => {
                ErrorOrigin::Quic(connection_error)
            }
            StreamErrorIncoming::StreamTerminated { error_code } => lost(format!(
                "{:?} stream was requested to stop sending with error code {}",
                stream, error_code
            )),
            StreamErrorIncoming::Unknown(error) => lost(format!(
                "an error occurred on the {:?} stream {}",
                stream, error
            )),
        }
    }
}

impl<S> UniStreams<S> {
    pub(crate) fn new(control: S, encoder: S, decoder: S) -> Self {
        Self {
            control,
            encoder,
            decoder,
        }
    }

    fn get_mut(&mut self, stream: UniStream) -> &mut S {
        match stream {
            UniStream::Control => &mut self.control,
            UniStream::QpackEncoder => &mut self.encoder,
            UniStream::QpackDecoder => &mut self.decoder,
        }
    }

    /// Hands the bytes waiting in `state` for `streams` to QUIC, in that
    /// order. Ready once all of them are with QUIC.
    pub(crate) fn poll_flush<B>(
        &mut self,
        state: &Mutex<State>,
        streams: &[UniStream],
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), FlushError>>
    where
        S: SendStream<B>,
        B: Buf,
    {
        let mut pending = false;
        for &kind in streams {
            let stream = self.get_mut(kind);
            let fail = |error| {
                Poll::Ready(Err(FlushError {
                    stream: kind,
                    error,
                }))
            };
            // A previous write may still be in progress.
            match stream.poll_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return fail(error),
                Poll::Pending => {
                    pending = true;
                    continue;
                }
            }
            let bytes = lock(state).take(kind);
            if bytes.is_empty() {
                continue;
            }
            if let Err(error) = stream.send_data(WriteBuf::raw(Bytes::from(bytes))) {
                return fail(error);
            }
            match stream.poll_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return fail(error),
                Poll::Pending => pending = true,
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::{GreasePosition, GreaseSetting};

    fn rejected(fingerprint: ClientFingerprint) -> bool {
        matches!(
            State::new(fingerprint, None),
            Err(error) if error.code == Code::H3_SETTINGS_ERROR
        )
    }

    #[test]
    fn fingerprints_that_cannot_be_sent_are_rejected() {
        let with_settings = |settings: Vec<(u64, u64)>| {
            let mut chrome = ClientFingerprint::chrome();
            chrome.settings = settings;
            chrome
        };
        assert!(State::new(ClientFingerprint::chrome(), None).is_ok());
        assert!(rejected(with_settings(vec![(1 << 62, 1)])));
        assert!(rejected(with_settings(vec![(0x01, 1 << 62)])));
        assert!(rejected(with_settings(vec![(0x01, 1), (0x01, 2)])));
        for http2 in [0x00, 0x02, 0x03, 0x04, 0x05] {
            assert!(rejected(with_settings(vec![(http2, 1)])), "{:#x}", http2);
        }

        let mut grease = ClientFingerprint::chrome();
        grease.grease_setting = Some(GreaseSetting {
            id: GreaseId::Fixed(0x01),
            value: GreaseValue::RandomU32,
            position: GreasePosition::SortedById,
        });
        assert!(rejected(grease.clone()));
        grease.grease_setting.as_mut().unwrap().id = GreaseId::Fixed(0x21);
        assert!(State::new(grease.clone(), None).is_ok());
        grease.grease_setting.as_mut().unwrap().value = GreaseValue::Fixed(u64::MAX);
        assert!(rejected(grease));

        let mut frame = ClientFingerprint::firefox();
        frame.grease_frame = Some(GreaseFrame::Fixed {
            frame_type: 1 << 62,
            payload: Vec::new(),
        });
        assert!(rejected(frame));
    }

    #[test]
    fn unusable_zero_rtt_settings_are_ignored() {
        // neqo accepts no table capacity of 2^30 or more.
        let remembered = PeerSettings {
            entries: vec![(setting::QPACK_MAX_TABLE_CAPACITY, 1 << 31)],
        };
        let state = State::new(ClientFingerprint::firefox(), Some(remembered)).unwrap();
        assert_eq!(state.zero_rtt_settings, None);

        let remembered = PeerSettings {
            entries: vec![(setting::QPACK_MAX_TABLE_CAPACITY, 4096)],
        };
        let state = State::new(ClientFingerprint::firefox(), Some(remembered.clone())).unwrap();
        assert_eq!(state.zero_rtt_settings, Some(remembered));
    }

    /// A started client whose server settings allow a dynamic table of
    /// 4096 bytes and `blocked_streams` blocked streams.
    fn started(fingerprint: ClientFingerprint, blocked_streams: u64) -> State {
        let settings = PeerSettings {
            entries: vec![
                (setting::QPACK_MAX_TABLE_CAPACITY, 4096),
                (setting::QPACK_BLOCKED_STREAMS, blocked_streams),
            ],
        };
        let mut state = State::new(fingerprint, Some(settings)).unwrap();
        state.start().unwrap();
        for stream in [UniStream::Control, UniStream::QpackEncoder] {
            state.take(stream);
        }
        state
    }

    fn lines(path: &str) -> FieldLines {
        [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
            ("x-custom-header", "a value"),
        ]
        .iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
    }

    /// Borrows `lines` as `encode_request` takes them.
    fn refs(lines: &FieldLines) -> Vec<(&[u8], &[u8])> {
        lines
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect()
    }

    /// Firefox sends a request's encoder instructions after its HEADERS
    /// frame: until then the encoder stream sends nothing, even if the
    /// connection driver writes the streams in between, and instructions of
    /// several requests keep their order.
    #[test]
    fn encoder_instructions_wait_for_the_headers_frame() {
        let mut state = started(ClientFingerprint::firefox(), 20);
        state.encode_request(0, &refs(&lines("/a")));
        assert!(!state.has_pending(UniStream::QpackEncoder));
        assert!(state.take(UniStream::QpackEncoder).is_empty());

        let mut other = lines("/b");
        other.push((b"x-other".to_vec(), b"b".to_vec()));
        state.encode_request(4, &refs(&other));
        state.section_done(0, true);
        assert!(state.take(UniStream::QpackEncoder).is_empty());
        state.section_done(4, true);
        let instructions = state.take(UniStream::QpackEncoder);

        // The same instructions as for two requests one after the other.
        let mut sequential = started(ClientFingerprint::firefox(), 20);
        sequential.encode_request(0, &refs(&lines("/a")));
        sequential.section_done(0, true);
        let mut expected = sequential.take(UniStream::QpackEncoder);
        sequential.encode_request(4, &refs(&other));
        sequential.section_done(4, true);
        expected.extend(sequential.take(UniStream::QpackEncoder));
        assert!(!instructions.is_empty());
        assert_eq!(instructions, expected);

        // Chrome writes them before the HEADERS frame.
        let mut state = started(ClientFingerprint::chrome(), 100);
        state.encode_request(0, &refs(&lines("/a")));
        assert!(state.has_pending(UniStream::QpackEncoder));
    }

    /// A field section whose HEADERS frame was never sent no longer counts
    /// as a blocked stream, so later requests may use the dynamic table.
    #[test]
    fn unsent_field_sections_are_forgotten() {
        // The first byte of the field section, after the frame type and a
        // length that fits one byte.
        let required_insert_count = |frame: &[u8]| {
            assert!(frame[1] < 0x40);
            frame[2]
        };
        for fingerprint in [ClientFingerprint::chrome(), ClientFingerprint::firefox()] {
            for sent in [true, false] {
                let mut state = started(fingerprint.clone(), 1);
                // Inserts, referenced before the server acknowledged them:
                // the one blocked stream allowed.
                let section = state.encode_request(0, &refs(&lines("/a")));
                assert_ne!(required_insert_count(&section), 0);
                state.section_done(0, sent);
                // While the first section blocks, the second cannot and
                // uses literals only.
                let section = state.encode_request(4, &refs(&lines("/b")));
                assert_eq!(required_insert_count(&section) == 0, sent);
                state.section_done(4, true);
            }
        }
    }

    /// A waker that records how often it was woken.
    #[derive(Default)]
    struct CountWaker(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Lost-wakeup check: a task that parked in `poll_decode` or
    /// `wait_for_settings` after `close` had drained and woken every parked
    /// task would never be woken again. Both check `closed` under the lock
    /// they park in, so once closed they return immediately instead.
    #[test]
    fn poll_decode_and_wait_for_settings_never_park_once_closed() {
        let mut state = started(ClientFingerprint::chrome(), 100);
        state.close();

        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        // Any section: the closed check runs before the section is even
        // looked at, so this never reaches the decoder.
        assert!(matches!(
            state.poll_decode(0, &[], &mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(!state.wait_for_settings(&waker));
    }

    /// `close` still wakes every task that had already parked before it ran
    /// (the behaviour the lost-wakeup fix must not regress).
    #[test]
    fn close_wakes_already_parked_tasks() {
        let mut state = started(ClientFingerprint::chrome(), 1);
        // One insert the decoder has not seen yet, so decoding blocks.
        let section = state.encode_request(0, &refs(&lines("/a")));
        let required_insert_count = section[2];
        assert_ne!(required_insert_count, 0, "the section must actually block");

        let decode_waker = Arc::new(CountWaker::default());
        let decode_waker_handle: Waker = decode_waker.clone().into();
        let mut cx = Context::from_waker(&decode_waker_handle);
        // Skip the HEADERS frame's type and (one-byte) length to get at the
        // QPACK-encoded section itself, as `poll_decode_fingerprinted`'s
        // caller already has by the time it decodes it.
        assert!(matches!(
            state.poll_decode(0, &section[2..], &mut cx),
            Poll::Pending
        ));

        let settings_waker = Arc::new(CountWaker::default());
        let settings_waker_handle: Waker = settings_waker.clone().into();
        assert!(state.wait_for_settings(&settings_waker_handle));

        state.close();
        assert_eq!(decode_waker.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            settings_waker.0.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// Chrome stops inserting while the encoder stream has more than 64 KiB
    /// waiting (quiche's `QpackEncoderStreamSender::CanWrite`).
    #[test]
    fn chrome_does_not_insert_behind_a_full_encoder_stream() {
        let fields = lines("/a");
        let fields = refs(&fields);
        let mut encoder = ChromiumEncoder::new(65536, Huffman::IfShorter, true);
        encoder
            .on_setting(setting::QPACK_MAX_TABLE_CAPACITY, 65536)
            .unwrap();
        encoder
            .on_setting(setting::QPACK_BLOCKED_STREAMS, 100)
            .unwrap();
        let mut section = Vec::new();
        encoder.encode_header_list(0, &fields, 64 * 1024, &mut section);
        assert_eq!(section[0], 0);
        assert!(encoder.take_instructions().is_empty());
        let mut section = Vec::new();
        encoder.encode_header_list(4, &fields, 0, &mut section);
        assert_ne!(section[0], 0);
        assert!(!encoder.take_instructions().is_empty());
    }
}
