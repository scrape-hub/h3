//! Opt-in client fingerprints: reproduce the HTTP/3 behaviour of a specific
//! client on the wire.
//!
//! Without a fingerprint h3 behaves exactly as upstream. A
//! [`ClientFingerprint`] passed to [`crate::client::Builder::fingerprint`]
//! takes over everything a server can observe above QUIC:
//!
//! - the SETTINGS frame: an arbitrary ordered list of parameters, including
//!   unknown identifiers, plus an optional reserved ("GREASE") setting,
//! - a reserved frame on the control stream directly after SETTINGS,
//! - PRIORITY_UPDATE frames on the control stream before each request,
//! - the order of the request pseudo-header fields,
//! - QPACK: a stateful encoder with the dynamic-table policy of Chromium
//!   (quiche) or Firefox (neqo), and a decoder with a dynamic table, so the
//!   advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` is honoured,
//! - the unidirectional streams: their opening order and when their stream
//!   type is sent.
//!
//! In fingerprint mode h3 never opens a reserved stream and never sends
//! reserved frames on request streams (upstream's `send_grease`).
//!
//! [`ClientFingerprint::chrome`], [`ClientFingerprint::firefox`] and
//! [`ClientFingerprint::safari`] are presets matching captures of Chrome 153,
//! Firefox 156 and Safari 27. Every field is public, so a preset can be
//! adjusted or a fingerprint built from [`ClientFingerprint::new`].
//!
//! Randomized values (GREASE identifiers, values and payloads) come from a
//! generator seeded by [`ClientFingerprint::rng_seed`] when set, which makes
//! the output reproducible in tests. Leave it `None` in production: a fixed
//! seed sends the same values on every connection.
//!
//! # Driving the connection
//!
//! The connection driver ([`crate::client::Connection::poll_close`]) reads
//! the server's QPACK encoder and decoder streams and writes the client's
//! decoder stream. It has to be polled for a response whose field section
//! references dynamic table entries to be decoded.
//!
//! # 0-RTT
//!
//! Server settings remembered from an earlier connection ([`PeerSettings`],
//! from [`crate::client::SendRequest::peer_settings`], or awaited with
//! [`crate::client::SendRequest::peer_settings_ready`]) and passed to
//! [`crate::client::Builder::zero_rtt_settings`] let the QPACK encoder use
//! the dynamic table before the server's SETTINGS frame arrives, as the
//! browsers do in 0-RTT (RFC 9114 section 7.2.4.2).
//!
//! # Requests without a body
//!
//! Chrome and Firefox send a request without a body as one STREAM frame
//! that carries the HEADERS frame and the FIN, in the same packet as the
//! request's PRIORITY_UPDATE frame and encoder-stream instructions. Send
//! such requests with [`crate::client::SendRequest::send_request_and_finish`],
//! which hands the HEADERS frame and the FIN to QUIC in one go; with
//! `send_request` and a later `finish`, QUIC may transmit in between and
//! send the FIN in a packet of its own.
//!
//! # Packets
//!
//! A fingerprinted client writes the frames of a request, and the bytes its
//! unidirectional streams send when the connection starts, while holding
//! back QUIC's transmission ([`crate::quic::OpenStreams::hold_transmit`]),
//! so that they go out in one packet as with the browsers. Without that,
//! quinn's connection driver, which every write wakes, can run on another
//! thread of a multi-threaded runtime between two writes and send them in
//! separate packets, mostly while it is busy anyway, such as right after
//! the handshake.
//!
//! # The end of a connection
//!
//! Neither browser sends GOAWAY as a client, and both usually let a
//! connection they no longer use end through the idle timeout, without a
//! packet. [`ClientFingerprint::close_on_drop`] decides what the client does
//! when its last `SendRequest` is dropped, and
//! [`ClientFingerprint::close_on_shutdown`] what
//! [`crate::client::SendRequest::close_connection`] sends when the
//! application shuts the client down; see [`ConnectionClose`].
//! [`crate::client::Connection::shutdown`] sends GOAWAY, which the browsers
//! do not.
//!
//! # What h3 does not control
//!
//! Everything below HTTP/3 belongs to the QUIC implementation: transport
//! parameters, packet sizes and numbers, and which stream data shares a
//! packet. h3 hands data to QUIC in the order the browsers do: at the start
//! the control stream (with the QPACK stream types that go out at once),
//! then for each request the PRIORITY_UPDATE frame, the encoder-stream
//! instructions and the HEADERS frame in the configured order. A QUIC
//! implementation that sends stream data in the order it was written (quinn
//! does) keeps that order within a packet. Whether the first write of the
//! connection and the first request share a packet depends on when QUIC
//! transmits; Chrome and Firefox send them in separate packets.

pub(crate) mod chromium;
pub(crate) mod decoder;
pub(crate) mod driver;
mod neqo;
mod priority;
pub(crate) mod state;
pub(crate) mod wire;

#[cfg(test)]
pub(crate) mod tests;

use crate::error::Code;

/// How a stack writes the priority of a PRIORITY_UPDATE frame: `u=N` unless
/// the urgency is 3, `i` if incremental.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriorityUpdate {
    /// quiche (Chromium): the members separated by `", "` (`u=0, i`).
    Quiche,
    /// neqo 0.36 on (Firefox 162 on): the members separated by `","`
    /// (`u=0,i`).
    Neqo,
}

/// Setting identifiers commonly found in client SETTINGS frames.
pub mod setting {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204). Its value is the
    /// dynamic table capacity the local QPACK decoder accepts.
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114). Its value limits the
    /// size of a received field section.
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    /// `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204). Its value is the number
    /// of streams the local QPACK decoder lets block.
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    /// `SETTINGS_H3_DATAGRAM` (RFC 9297).
    pub const H3_DATAGRAM: u64 = 0x33;
    /// `SETTINGS_H3_DATAGRAM` of draft-ietf-masque-h3-datagram-04.
    pub const H3_DATAGRAM_DRAFT04: u64 = 0xff_d277;
    /// `SETTINGS_ENABLE_WEBTRANSPORT` of draft-ietf-webtrans-http3-02.
    pub const ENABLE_WEBTRANSPORT_DRAFT02: u64 = 0x2b60_3742;
}

/// Everything above QUIC that identifies an HTTP/3 client implementation.
///
/// See the [module documentation](self) for an overview.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ClientFingerprint {
    /// SETTINGS parameters `(identifier, value)` in wire order. Unknown
    /// identifiers are sent as given. The QPACK decoder uses the values of
    /// [`setting::QPACK_MAX_TABLE_CAPACITY`] and
    /// [`setting::QPACK_BLOCKED_STREAMS`] (0 when absent), and
    /// [`setting::MAX_FIELD_SECTION_SIZE`] limits received field sections
    /// (unlimited when absent), so what is advertised is also what is
    /// enforced.
    pub settings: Vec<(u64, u64)>,
    /// A reserved setting (RFC 9114 section 7.2.4.1) added to SETTINGS.
    pub grease_setting: Option<GreaseSetting>,
    /// A reserved frame (RFC 9114 section 7.2.8) sent on the control stream
    /// directly after SETTINGS.
    pub grease_frame: Option<GreaseFrame>,
    /// Send a PRIORITY_UPDATE frame (RFC 9218) on the control stream before
    /// a request whose `priority` header field holds a priority other than
    /// the default (urgency 3, not incremental), as quiche and neqo 0.36
    /// do. The header field is read as quiche reads a priority field value
    /// (`u` from 0 to 7, `i` a boolean, anything else ignored); the frame
    /// carries the priority as the stack writes it ([`PriorityUpdate`]).
    pub priority_update: Option<PriorityUpdate>,
    /// Order of the request pseudo-header fields. Pseudo-header fields a
    /// request has but the list lacks follow in the order `:method`,
    /// `:scheme`, `:authority`, `:path`, `:protocol`. A request can override
    /// the order with a [`PseudoOrder`] extension. Regular header fields
    /// keep the order of the request's `HeaderMap`.
    pub pseudo_order: Vec<PseudoHeader>,
    /// How field sections are compressed and decompressed.
    pub qpack: QpackPolicy,
    /// How the unidirectional streams are opened and written.
    pub streams: StreamPolicy,
    /// What the client does when its last
    /// [`SendRequest`](crate::client::SendRequest) is dropped: how it ends
    /// a connection it no longer uses.
    pub close_on_drop: ConnectionClose,
    /// What [`SendRequest::close_connection`](crate::client::SendRequest::close_connection)
    /// sends: how the client ends its connections when it shuts down.
    pub close_on_shutdown: ConnectionClose,
    /// Seed for the GREASE values. `None` draws them at random, which is
    /// what production code wants.
    pub rng_seed: Option<u64>,
}

impl ClientFingerprint {
    /// A neutral fingerprint: no GREASE, no PRIORITY_UPDATE, the upstream
    /// pseudo-header order and stream order, QPACK without a dynamic table,
    /// and upstream's CONNECTION_CLOSE (`H3_NO_ERROR`, "Connection closed by
    /// client") to end a connection.
    pub fn new(settings: Vec<(u64, u64)>) -> Self {
        Self {
            settings,
            grease_setting: None,
            grease_frame: None,
            priority_update: None,
            pseudo_order: vec![
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Authority,
                PseudoHeader::Path,
            ],
            qpack: QpackPolicy {
                encoder: QpackEncoder::Static {
                    huffman: Huffman::Always,
                },
                decoder: QpackDecoder::Chromium,
            },
            streams: StreamPolicy {
                open_order: [
                    UniStream::Control,
                    UniStream::QpackEncoder,
                    UniStream::QpackDecoder,
                ],
                encoder_type: StreamTypeTiming::Immediately,
                decoder_type: StreamTypeTiming::Immediately,
                encoder_before_headers: true,
            },
            close_on_drop: ConnectionClose::upstream(),
            close_on_shutdown: ConnectionClose::upstream(),
            rng_seed: None,
        }
    }

    /// Chrome 153 (quiche), as captured against www.google.com on Windows.
    ///
    /// - SETTINGS `01=65536, 06=262144, 07=100, 33=1` and a reserved setting,
    ///   all sorted by identifier. The reserved identifier is `0x1f * N +
    ///   0x21` with a random 32-bit `N`, its value a random 32-bit number,
    ///   both in the shortest varint encoding (8 bytes for almost every
    ///   identifier and for three quarters of the values).
    /// - A reserved frame after SETTINGS: type `0x1f * N + 0x21` (random
    ///   32-bit `N`), `N % 4` random payload bytes.
    /// - PRIORITY_UPDATE before every request whose `priority` header is not
    ///   the default priority.
    /// - Pseudo-header order `:method, :authority, :scheme, :path`.
    /// - quiche's QPACK encoder: dynamic table of up to 65536 bytes, almost
    ///   every field inserted and referenced by the same request, Huffman
    ///   only where shorter, cookies split into one field per cookie.
    /// - Streams opened as control, QPACK decoder, QPACK encoder. The
    ///   control stream is written at once; the QPACK streams send their
    ///   type with their first instruction.
    /// - Nothing is sent when the last `SendRequest` is dropped
    ///   ([`ConnectionClose::IdleTimeout`]): Chromium closes the connection
    ///   of a session it tears down silently. At shutdown a transport
    ///   CONNECTION_CLOSE ([`ConnectionClose::chrome_shutdown`]), as
    ///   Chromium's session pool closes all sessions when it is destroyed.
    pub fn chrome() -> Self {
        Self {
            settings: vec![
                (setting::QPACK_MAX_TABLE_CAPACITY, 65536),
                (setting::MAX_FIELD_SECTION_SIZE, 262_144),
                (setting::QPACK_BLOCKED_STREAMS, 100),
                (setting::H3_DATAGRAM, 1),
            ],
            grease_setting: Some(GreaseSetting {
                id: GreaseId::RandomU32,
                value: GreaseValue::RandomU32,
                position: GreasePosition::SortedById,
            }),
            grease_frame: Some(GreaseFrame::Chromium),
            priority_update: Some(PriorityUpdate::Quiche),
            pseudo_order: vec![
                PseudoHeader::Method,
                PseudoHeader::Authority,
                PseudoHeader::Scheme,
                PseudoHeader::Path,
            ],
            qpack: QpackPolicy {
                encoder: QpackEncoder::Chromium {
                    max_table_capacity: 65536,
                    huffman: Huffman::IfShorter,
                    cookie_crumbling: true,
                },
                decoder: QpackDecoder::Chromium,
            },
            streams: StreamPolicy {
                open_order: [
                    UniStream::Control,
                    UniStream::QpackDecoder,
                    UniStream::QpackEncoder,
                ],
                encoder_type: StreamTypeTiming::WithFirstInstruction,
                decoder_type: StreamTypeTiming::WithFirstInstruction,
                encoder_before_headers: true,
            },
            close_on_drop: ConnectionClose::IdleTimeout,
            close_on_shutdown: ConnectionClose::chrome_shutdown(),
            rng_seed: None,
        }
    }

    /// Firefox 156 (neqo 0.30.1), as captured against www.google.com on
    /// Windows.
    ///
    /// - SETTINGS `01=65536, 07=20, 2b603742=0, ffd277=1, 33=1, 08=1`, no
    ///   reserved setting.
    /// - A reserved frame after SETTINGS: type `0x1f * (r >> 7) + 0x21`
    ///   (random 64-bit `r`), 0 to 7 random payload bytes.
    /// - Pseudo-header order `:method, :scheme, :authority, :path`.
    /// - neqo's QPACK encoder: dynamic table of up to 65536 bytes, only
    ///   fields whose name is in neither table are inserted, always Huffman.
    /// - Streams opened as control, QPACK encoder, QPACK decoder, all
    ///   written at once.
    /// - An application CONNECTION_CLOSE with `H3_NO_ERROR` and an empty
    ///   reason phrase when the last `SendRequest` is dropped and at
    ///   shutdown ([`ConnectionClose::firefox`]), as Firefox closes a
    ///   connection it gives up.
    pub fn firefox() -> Self {
        Self {
            settings: vec![
                (setting::QPACK_MAX_TABLE_CAPACITY, 65536),
                (setting::QPACK_BLOCKED_STREAMS, 20),
                (setting::ENABLE_WEBTRANSPORT_DRAFT02, 0),
                (setting::H3_DATAGRAM_DRAFT04, 1),
                (setting::H3_DATAGRAM, 1),
                (setting::ENABLE_CONNECT_PROTOCOL, 1),
            ],
            grease_setting: None,
            grease_frame: Some(GreaseFrame::Neqo),
            priority_update: None,
            pseudo_order: vec![
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Authority,
                PseudoHeader::Path,
            ],
            qpack: QpackPolicy {
                encoder: QpackEncoder::Neqo {
                    max_table_capacity: 65536,
                    huffman: Huffman::Always,
                    max_tracked_streams: 1000,
                },
                decoder: QpackDecoder::Neqo,
            },
            streams: StreamPolicy {
                open_order: [
                    UniStream::Control,
                    UniStream::QpackEncoder,
                    UniStream::QpackDecoder,
                ],
                encoder_type: StreamTypeTiming::Immediately,
                decoder_type: StreamTypeTiming::Immediately,
                encoder_before_headers: false,
            },
            close_on_drop: ConnectionClose::firefox(),
            close_on_shutdown: ConnectionClose::firefox(),
            rng_seed: None,
        }
    }

    /// Safari 26.6.2 and 27.0 (Apple's HTTP/3 stack), as captured on macOS
    /// 26.6.2 against a server that decrypted the connection; Safari on
    /// macOS 14.7 to 26.5.1 and iOS 17.5 to 26.5 sends the same layer.
    ///
    /// - SETTINGS `01=16383, 07=100` and a reserved setting after them: the
    ///   identifier `0x1f * N + 0x21` with a random 32-bit `N`, the value a
    ///   random 32-bit number, as quiche draws them (sorting by identifier
    ///   puts it last).
    /// - No reserved frame, no PRIORITY_UPDATE.
    /// - Pseudo-header order `:method, :scheme, :authority, :path`.
    /// - Apple's QPACK encoder ([`QpackEncoder::Apple`]): a field goes into
    ///   the dynamic table the second time it occurs within four field
    ///   sections (a window of three before it); the table capacity is
    ///   the server's, set when its SETTINGS arrive. The own limit of 16383
    ///   bytes (Safari's advertised decoder capacity) is assumed; the capture
    ///   only shows servers with 4096. Cookies are split into one field per
    ///   cookie before encoding (by the caller).
    /// - Streams opened as control, QPACK encoder, QPACK decoder; the control
    ///   stream is written at once, the QPACK streams send their type with
    ///   their first instruction (the encoder's is the capacity).
    /// - Nothing is sent when the last `SendRequest` is dropped; at shutdown
    ///   an application CONNECTION_CLOSE with `H3_NO_ERROR` and no reason, as
    ///   Safari closed a connection it gave up.
    pub fn safari() -> Self {
        Self {
            settings: vec![
                (setting::QPACK_MAX_TABLE_CAPACITY, 16383),
                (setting::QPACK_BLOCKED_STREAMS, 100),
            ],
            grease_setting: Some(GreaseSetting {
                id: GreaseId::RandomU32,
                value: GreaseValue::RandomU32,
                position: GreasePosition::SortedById,
            }),
            grease_frame: None,
            priority_update: None,
            pseudo_order: vec![
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Authority,
                PseudoHeader::Path,
            ],
            qpack: QpackPolicy {
                encoder: QpackEncoder::Apple {
                    max_table_capacity: 16383,
                    huffman: Huffman::IfShorter,
                    window: 3,
                },
                decoder: QpackDecoder::Chromium,
            },
            streams: StreamPolicy {
                open_order: [
                    UniStream::Control,
                    UniStream::QpackEncoder,
                    UniStream::QpackDecoder,
                ],
                encoder_type: StreamTypeTiming::WithFirstInstruction,
                decoder_type: StreamTypeTiming::WithFirstInstruction,
                encoder_before_headers: true,
            },
            close_on_drop: ConnectionClose::IdleTimeout,
            close_on_shutdown: ConnectionClose::firefox(),
            rng_seed: None,
        }
    }

    /// The value advertised for setting `id`, if any.
    pub fn setting(&self, id: u64) -> Option<u64> {
        self.settings
            .iter()
            .find(|(setting, _)| *setting == id)
            .map(|(_, value)| *value)
    }
}

/// A reserved setting of the form `0x1f * N + 0x21`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GreaseSetting {
    /// The identifier.
    pub id: GreaseId,
    /// The value.
    pub value: GreaseValue,
    /// Where the setting goes in the frame.
    pub position: GreasePosition,
}

/// The identifier of a reserved setting or frame type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GreaseId {
    /// `0x1f * N + 0x21` with a random 32-bit `N` (quiche).
    RandomU32,
    /// A fixed identifier.
    Fixed(u64),
}

/// The value of a reserved setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GreaseValue {
    /// A random 32-bit number (quiche).
    RandomU32,
    /// A fixed value.
    Fixed(u64),
}

/// Where a reserved setting goes in the SETTINGS frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GreasePosition {
    /// Sort all settings, the reserved one included, by identifier (quiche
    /// serializes its settings map that way).
    SortedById,
}

/// The reserved frame sent on the control stream after SETTINGS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GreaseFrame {
    /// quiche: type `0x1f * N + 0x21` with a random 32-bit `N`, and `N % 4`
    /// random payload bytes.
    Chromium,
    /// neqo: type `0x1f * (r >> 7) + 0x21` with a random 64-bit `r`, and 0
    /// to 7 random payload bytes.
    Neqo,
    /// A fixed frame.
    Fixed {
        /// The frame type.
        frame_type: u64,
        /// The frame payload.
        payload: Vec<u8>,
    },
}

/// A request pseudo-header field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PseudoHeader {
    /// `:method`
    Method,
    /// `:scheme`
    Scheme,
    /// `:authority`
    Authority,
    /// `:path`
    Path,
    /// `:protocol` (extended CONNECT)
    Protocol,
}

/// Pseudo-header order for one request, set as a request extension. It
/// takes precedence over [`ClientFingerprint::pseudo_order`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PseudoOrder(pub Vec<PseudoHeader>);

/// QPACK behaviour.
#[derive(Debug, Clone, PartialEq)]
pub struct QpackPolicy {
    /// How request field sections are encoded.
    pub encoder: QpackEncoder,
    /// Which decoder instructions acknowledge received field sections.
    pub decoder: QpackDecoder,
}

/// The QPACK encoder of a client implementation.
///
/// The dynamic table capacity is the smaller of `max_table_capacity` and
/// the server's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`; no more streams than
/// the server's `SETTINGS_QPACK_BLOCKED_STREAMS` are let block.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum QpackEncoder {
    /// Static table and literals only (upstream h3).
    Static {
        /// Huffman coding of string literals.
        huffman: Huffman,
    },
    /// quiche's `QpackEncoder`: fields are inserted with a static or dynamic
    /// name reference or a literal name and referenced by the same field
    /// section; the oldest quarter of the table is left to drain (entries
    /// there are duplicated instead of referenced).
    Chromium {
        /// The largest dynamic table capacity the encoder uses.
        max_table_capacity: u64,
        /// Huffman coding of string literals (Chromium: only if shorter).
        huffman: Huffman,
        /// Split `cookie` values at `;` into one field per cookie, skipping
        /// one space after each separator (RFC 9114 section 4.2.1).
        cookie_crumbling: bool,
    },
    /// neqo's `Encoder`: only fields whose name is in neither the static nor
    /// the dynamic table are inserted (with a literal name) and referenced
    /// after the base of the same field section; all other fields are
    /// literals with a name reference.
    Neqo {
        /// The largest dynamic table capacity the encoder uses.
        max_table_capacity: u64,
        /// Huffman coding of string literals (Firefox: always).
        huffman: Huffman,
        /// Streams with unacknowledged references tracked at most; beyond
        /// that the dynamic table is not used.
        max_tracked_streams: usize,
    },
    /// Safari's encoder (see [`ClientFingerprint::safari`]): a field is
    /// inserted when it occurred in one of the last `window` field sections
    /// and referenced after the base; a field whose name is in neither table
    /// but occurred with another value first gets an entry with that name
    /// and an empty value; `:path` and `content-length` are never inserted.
    /// Names refer to the static table, else to the oldest dynamic entry
    /// with the name. The table bookkeeping is neqo's.
    Apple {
        /// The largest dynamic table capacity the encoder uses.
        max_table_capacity: u64,
        /// Huffman coding of string literals (Safari: only if shorter).
        huffman: Huffman,
        /// How many earlier field sections a field is remembered for.
        window: usize,
    },
}

/// Huffman coding of QPACK string literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Huffman {
    /// Always Huffman-code strings.
    Always,
    /// Huffman-code a string only when that makes it strictly shorter.
    IfShorter,
}

/// The decoder-stream behaviour of a client implementation. The decoder's
/// capacity and blocked-stream limit are the advertised settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QpackDecoder {
    /// quiche: a Section Acknowledgment after decoding a field section that
    /// references the dynamic table, then an Insert Count Increment for any
    /// entries still unacknowledged; a Stream Cancellation whenever a
    /// request is abandoned before its end while the advertised capacity is
    /// not zero.
    ///
    /// A request counts as abandoned when its `RequestStream` is dropped, or
    /// `stop_sending` is called, before the end of the response was read
    /// and before its FIN arrived (quiche: `!fin_received()`). h3 learns of
    /// a FIN by reading, so it also looks for one, without waiting, after
    /// the response head and when `stop_sending` is called: a response
    /// without a body dropped after its head is not cancelled if its FIN
    /// came with it.
    Chromium,
    /// neqo: a Section Acknowledgment after decoding a field section that
    /// references the dynamic table; an Insert Count Increment for new
    /// entries whenever the decoder stream is written; a Stream Cancellation
    /// when a request is abandoned (as for [`Self::Chromium`]) while the
    /// table capacity is not zero.
    Neqo,
}

/// The unidirectional streams of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPolicy {
    /// The order in which the streams are opened, which determines their
    /// stream IDs (2, 6, 10) and the order of the data written when the
    /// connection starts. A stream listed twice is opened once; streams
    /// missing from the list follow in the order control, encoder, decoder.
    pub open_order: [UniStream; 3],
    /// When the QPACK encoder stream sends its stream type.
    pub encoder_type: StreamTypeTiming,
    /// When the QPACK decoder stream sends its stream type.
    pub decoder_type: StreamTypeTiming,
    /// Hand the encoder-stream instructions of a request to QUIC before its
    /// HEADERS frame (Chromium) instead of after it (neqo). With a transport
    /// that sends streams in the order their data was written, this decides
    /// which comes first in a packet.
    pub encoder_before_headers: bool,
}

/// A unidirectional stream opened by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UniStream {
    /// The control stream.
    Control,
    /// The QPACK encoder stream.
    QpackEncoder,
    /// The QPACK decoder stream.
    QpackDecoder,
}

/// When a QPACK stream sends its stream type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamTypeTiming {
    /// When the connection starts.
    Immediately,
    /// Together with the first instruction written to the stream (quiche).
    WithFirstInstruction,
}

/// How a client ends a connection: when its last
/// [`SendRequest`](crate::client::SendRequest) is dropped
/// ([`ClientFingerprint::close_on_drop`]) or when the application shuts it
/// down ([`ClientFingerprint::close_on_shutdown`]).
///
/// Chrome and Firefox keep an unused connection until its idle timeout
/// (30 seconds for both) expires, which ends it without a packet (RFC 9000
/// section 10.1): quiche closes a client connection silently on idle
/// timeout when no stream is open, neqo always does, and neither sends
/// PINGs to keep a connection without open requests alive. They close a
/// connection explicitly when they give it up early:
///
/// - Chrome closes a session it tears down silently. When its session pool
///   is destroyed (the browser or its network service shuts down), it
///   closes every session with a transport CONNECTION_CLOSE (frame type
///   0x1c): error code NO_ERROR, frame type 0 and the reason phrase
///   `70:net error` (`QUIC_CONNECTION_CANCELLED`).
/// - Firefox sends an application CONNECTION_CLOSE (frame type 0x1d) with
///   `H3_NO_ERROR` (0x100) and an empty reason phrase.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionClose {
    /// Send nothing and leave the connection to its idle timeout, as the
    /// browsers do with connections they no longer use.
    ///
    /// The connection stays open until then: keep polling the connection
    /// driver ([`crate::client::Connection::poll_close`]), which returns
    /// [`crate::error::ConnectionError::Timeout`] when the timeout expires.
    /// Dropping every handle to the QUIC connection earlier closes it
    /// anyway in QUIC implementations that close on drop (quinn sends an
    /// application close with code 0 and no reason). A QUIC keep-alive
    /// that sends PINGs regardless of open streams (quinn's
    /// `keep_alive_interval`) keeps the connection from ever idling out.
    IdleTimeout,
    /// Close the connection with an application CONNECTION_CLOSE frame
    /// (type 0x1d) carrying `code` and the reason phrase `reason`.
    Application {
        /// The HTTP/3 error code.
        code: Code,
        /// The reason phrase, empty for none.
        reason: String,
    },
    /// Close the connection with a transport CONNECTION_CLOSE frame (type
    /// 0x1c) carrying the transport error `code`, the frame type
    /// `frame_type` (0 when `None`) and the reason phrase `reason`, through
    /// [`crate::quic::OpenStreams::close_transport`]. The connection driver
    /// then returns a local error with `H3_NO_ERROR` for `code` 0 (NO_ERROR)
    /// and `H3_INTERNAL_ERROR` otherwise.
    Transport {
        /// The QUIC transport error code.
        code: u64,
        /// The type of the frame that caused the error.
        frame_type: Option<u64>,
        /// The reason phrase, empty for none.
        reason: String,
    },
}

impl ConnectionClose {
    /// Chrome's close at shutdown: a transport CONNECTION_CLOSE with
    /// NO_ERROR, frame type 0 and the reason phrase `70:net error`.
    pub fn chrome_shutdown() -> Self {
        Self::Transport {
            code: 0,
            frame_type: Some(0),
            reason: "70:net error".to_string(),
        }
    }

    /// Firefox's close: an application CONNECTION_CLOSE with `H3_NO_ERROR`
    /// and no reason phrase.
    pub fn firefox() -> Self {
        Self::Application {
            code: Code::H3_NO_ERROR,
            reason: String::new(),
        }
    }

    /// Upstream h3's close: an application CONNECTION_CLOSE with
    /// `H3_NO_ERROR` and the reason phrase "Connection closed by client".
    pub fn upstream() -> Self {
        Self::Application {
            code: Code::H3_NO_ERROR,
            reason: "Connection closed by client".to_string(),
        }
    }
}

/// Server settings remembered from an earlier connection, used for requests
/// sent in 0-RTT (RFC 9114 section 7.2.4.2).
///
/// Obtain them with [`crate::client::SendRequest::peer_settings`] and store
/// them with the session ticket; pass them to
/// [`crate::client::Builder::zero_rtt_settings`] when resuming.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerSettings {
    /// The server's settings `(identifier, value)` in wire order, as far as
    /// h3 knows them (QPACK, field section size, extended CONNECT,
    /// datagrams, WebTransport); other identifiers are not kept.
    pub entries: Vec<(u64, u64)>,
}

impl PeerSettings {
    /// The value of setting `id`, if the server sent it.
    pub fn get(&self, id: u64) -> Option<u64> {
        self.entries
            .iter()
            .find(|(setting, _)| *setting == id)
            .map(|(_, value)| *value)
    }
}

/// Field lines `(name, value)` in wire order.
pub(crate) type FieldLines = Vec<(Vec<u8>, Vec<u8>)>;

/// The size of a field section as RFC 9114 section 4.2.2 counts it: name
/// and value lengths plus 32 bytes per field line. Generic over borrowed
/// ([`Header::lines`](super::proto::headers::Header::lines), the encoding
/// path) and owned ([`FieldLines`], decoded off the wire) field lines alike.
pub(crate) fn field_section_size<N: AsRef<[u8]>, V: AsRef<[u8]>>(lines: &[(N, V)]) -> u64 {
    lines
        .iter()
        .map(|(name, value)| (name.as_ref().len() + value.as_ref().len() + 32) as u64)
        .sum()
}

/// A match in the QPACK static table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StaticMatch {
    pub(crate) index: u64,
    pub(crate) value_matches: bool,
}

/// The static table by name: the `(index, value)` of each entry with the
/// name, in table order.
type StaticIndex = std::collections::HashMap<&'static [u8], Vec<(u64, &'static [u8])>>;

/// Looks `name`/`value` up in the static table: the entry matching both,
/// else the first entry with the name. quiche and neqo agree on this.
pub(crate) fn static_find(name: &[u8], value: &[u8]) -> Option<StaticMatch> {
    use crate::qpack::static_::StaticTable;

    static INDEX: std::sync::OnceLock<StaticIndex> = std::sync::OnceLock::new();
    let index = INDEX.get_or_init(|| {
        let mut index = StaticIndex::new();
        for i in 0.. {
            let Ok(field) = StaticTable::get(i) else {
                break;
            };
            index
                .entry(&field.name[..])
                .or_default()
                .push((i as u64, &field.value[..]));
        }
        index
    });
    let entries = index.get(name)?;
    Some(match entries.iter().find(|(_, v)| *v == value) {
        Some(&(index, _)) => StaticMatch {
            index,
            value_matches: true,
        },
        None => StaticMatch {
            index: entries[0].0,
            value_matches: false,
        },
    })
}

/// Errors of the stateful QPACK encoders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EncoderError {
    /// The peer's decoder stream carried an invalid instruction
    /// (QPACK_DECODER_STREAM_ERROR).
    DecoderStream(&'static str),
    /// The server's settings contradict the remembered ones.
    SettingsMismatch,
    /// The dynamic table cannot make room (neqo; not an error on the wire).
    DynamicTableFull,
}
