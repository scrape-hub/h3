//! The fingerprint encoders against bytes captured from Chrome 153 and
//! Firefox 156.

pub(crate) mod captures;
pub(crate) mod safari_captures;

use super::chromium::ChromiumEncoder;
use super::neqo::NeqoEncoder;
use super::wire::{self, Rng};
use super::*;

use captures::*;

pub(crate) fn hex(parts: &[&str]) -> Vec<u8> {
    let s: String = parts.concat();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fields<'a>(list: &'a [(&str, &str)]) -> Vec<(&'a [u8], &'a [u8])> {
    list.iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect()
}

pub(crate) fn headers_frame(section: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    wire::put_varint(&mut frame, wire::FRAME_HEADERS);
    wire::put_varint(&mut frame, section.len() as u64);
    frame.extend_from_slice(section);
    frame
}

/// Reads a QUIC varint.
fn get_varint(buf: &mut &[u8]) -> u64 {
    let len = 1 << (buf[0] >> 6);
    let mut v = u64::from(buf[0] & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    *buf = &buf[len..];
    v
}

/// Splits `(type, payload)` frames off a control stream after its type.
pub(crate) fn frames(mut buf: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let ty = get_varint(&mut buf);
        let len = get_varint(&mut buf) as usize;
        out.push((ty, buf[..len].to_vec()));
        buf = &buf[len..];
    }
    out
}

/// Chrome's reserved setting and frame of the capture, as fixed values.
pub(crate) fn chrome_capture_grease(control: &[u8]) -> (GreaseSetting, GreaseFrame) {
    let frames = frames(&control[1..]);
    let mut settings = frames[0].1.as_slice();
    let mut last = (0, 0);
    while !settings.is_empty() {
        last = (get_varint(&mut settings), get_varint(&mut settings));
    }
    (
        GreaseSetting {
            id: GreaseId::Fixed(last.0),
            value: GreaseValue::Fixed(last.1),
            position: GreasePosition::SortedById,
        },
        GreaseFrame::Fixed {
            frame_type: frames[1].0,
            payload: frames[1].1.clone(),
        },
    )
}

#[test]
fn chrome_control_stream() {
    let captured = hex(CHROME_CONTROL);
    let fp = ClientFingerprint::chrome();
    let (grease_setting, grease_frame) = chrome_capture_grease(&captured);
    let mut rng = Rng::new(Some(1));

    let mut stream = vec![wire::STREAM_TYPE_CONTROL as u8];
    stream.extend(wire::settings_frame(
        &fp.settings,
        Some(&grease_setting),
        &mut rng,
    ));
    stream.extend(wire::grease_frame(&grease_frame, &mut rng));
    stream.extend(wire::priority_update_frame(0, b"u=4, i"));
    stream.extend(wire::priority_update_frame(4, b"u=0, i"));
    assert_eq!(stream, captured);
}

#[test]
fn firefox_control_stream() {
    let captured = hex(FIREFOX_CONTROL);
    let fp = ClientFingerprint::firefox();
    let frames = frames(&captured[1..]);
    let grease = GreaseFrame::Fixed {
        frame_type: frames[1].0,
        payload: frames[1].1.clone(),
    };
    let mut rng = Rng::new(Some(1));

    let mut stream = vec![wire::STREAM_TYPE_CONTROL as u8];
    stream.extend(wire::settings_frame(&fp.settings, None, &mut rng));
    stream.extend(wire::grease_frame(&grease, &mut rng));
    assert_eq!(stream, captured);
}

/// Safari 27.0's control stream (captured, decrypted by the server): the
/// SETTINGS frame with the reserved setting last and nothing else.
#[test]
fn safari_control_stream() {
    let captured = hex(&[
        "00",
        "0412",
        "01",
        "7fff",
        "07",
        "4064",
        "c0000012f64474a9",
        "bc7ef733",
    ]);
    let mut fp = ClientFingerprint::safari();
    fp.grease_setting = Some(GreaseSetting {
        id: GreaseId::Fixed(0x12_f644_74a9),
        value: GreaseValue::Fixed(1_014_953_779),
        position: GreasePosition::SortedById,
    });
    assert_eq!(start_control(&fp, 1), captured);
    // Random reserved settings are sorted after 01 and 07 as well.
    let control = start_control(&ClientFingerprint::safari(), 7);
    let settings = frames(&control[1..]);
    assert_eq!(settings.len(), 1);
    assert_eq!(&settings[0].1[..6], hex(&["01", "7fff", "07", "4064"]));
}

/// The control stream a fingerprint starts with.
fn start_control(fingerprint: &ClientFingerprint, seed: u64) -> Vec<u8> {
    let mut fingerprint = fingerprint.clone();
    fingerprint.rng_seed = Some(seed);
    let mut state = super::state::State::new(fingerprint, None).unwrap();
    state.start().unwrap();
    state.take(UniStream::Control)
}

#[test]
fn grease_is_seeded_and_well_formed() {
    let is_reserved = |id: u64| id >= 0x21 && (id - 0x21) % 0x1f == 0;
    for fingerprint in [ClientFingerprint::chrome(), ClientFingerprint::firefox()] {
        assert_eq!(
            start_control(&fingerprint, 1),
            start_control(&fingerprint, 1)
        );
        assert_ne!(
            start_control(&fingerprint, 1),
            start_control(&fingerprint, 2)
        );

        for seed in 0..64 {
            let control = start_control(&fingerprint, seed);
            let frames = frames(&control[1..]);
            assert_eq!(frames.len(), 2);
            let mut payload = frames[0].1.as_slice();
            let mut settings = Vec::new();
            while !payload.is_empty() {
                settings.push((get_varint(&mut payload), get_varint(&mut payload)));
            }
            let (frame_type, frame_payload) = &frames[1];
            assert!(is_reserved(*frame_type));
            if fingerprint.grease_setting.is_some() {
                // quiche: the configured settings plus one reserved
                // setting, sorted by identifier; the frame's payload length
                // is N % 4 of its type.
                assert_eq!(settings.len(), fingerprint.settings.len() + 1);
                assert!(settings.windows(2).all(|w| w[0].0 < w[1].0));
                assert!(settings.iter().any(|(id, _)| is_reserved(*id)));
                let n = (frame_type - 0x21) / 0x1f;
                assert_eq!(frame_payload.len() as u64, n % 4);
            } else {
                // neqo: the configured settings as they are, 0 to 7
                // payload bytes.
                assert_eq!(settings, fingerprint.settings);
                assert!(frame_payload.len() <= 7);
            }
        }
    }
}

/// Server SETTINGS of the captures (www.google.com).
const SERVER_TABLE_CAPACITY: u64 = 65536;
const SERVER_BLOCKED_STREAMS: u64 = 100;

#[test]
fn chrome_qpack() {
    let mut enc = ChromiumEncoder::new(65536, Huffman::IfShorter, true);
    enc.on_setting(setting::QPACK_MAX_TABLE_CAPACITY, SERVER_TABLE_CAPACITY)
        .unwrap();
    enc.on_setting(setting::QPACK_BLOCKED_STREAMS, SERVER_BLOCKED_STREAMS)
        .unwrap();

    let mut encoder_stream = vec![wire::STREAM_TYPE_ENCODER as u8];

    let mut section = Vec::new();
    enc.encode_header_list(0, &fields(CHROME_FIELDS_0), 0, &mut section);
    encoder_stream.extend(enc.take_instructions());
    assert_eq!(headers_frame(&section), hex(CHROME_HEADERS_0));

    // The server's decoder stream: type, Section Acknowledgment for 0.
    assert_eq!(hex(CHROME_SERVER_DECODER_BEFORE_4), [0x03, 0x80]);
    enc.on_header_acknowledgement(0).unwrap();

    let mut section = Vec::new();
    enc.encode_header_list(4, &fields(CHROME_FIELDS_4), 0, &mut section);
    encoder_stream.extend(enc.take_instructions());
    assert_eq!(headers_frame(&section), hex(CHROME_HEADERS_4));

    assert_eq!(encoder_stream, hex(CHROME_ENCODER));
}

#[test]
fn firefox_qpack() {
    let mut enc = NeqoEncoder::new(65536, Huffman::Always, 1000);
    enc.set_qpack_settings(SERVER_TABLE_CAPACITY, SERVER_BLOCKED_STREAMS)
        .unwrap();
    enc.send_encoder_updates().unwrap();

    let mut encoder_stream = vec![wire::STREAM_TYPE_ENCODER as u8];
    encoder_stream.extend(enc.take_instructions());

    let mut section = Vec::new();
    enc.encode_header_block(&fields(FIREFOX_FIELDS_0), 0, &mut section);
    encoder_stream.extend(enc.take_instructions());
    assert_eq!(headers_frame(&section), hex(FIREFOX_HEADERS_0));

    // The server acknowledged stream 0 before Firefox sent stream 4.
    enc.on_header_ack(0).unwrap();

    let mut section = Vec::new();
    enc.encode_header_block(&fields(FIREFOX_FIELDS_4), 4, &mut section);
    encoder_stream.extend(enc.take_instructions());
    assert_eq!(headers_frame(&section), hex(FIREFOX_HEADERS_4));

    assert_eq!(encoder_stream, hex(FIREFOX_ENCODER));
}

/// The indexed lookup finds what a scan of the static table finds: the
/// entry matching name and value, else the first with the name.
#[test]
fn static_find_agrees_with_the_table() {
    use crate::qpack::static_::StaticTable;

    let fields: Vec<_> = (0..)
        .map_while(|i| StaticTable::get(i).ok())
        .map(|f| (f.name.to_vec(), f.value.to_vec()))
        .collect();
    let scan = |name: &[u8], value: &[u8]| {
        let exact = fields.iter().position(|(n, v)| n == name && v == value);
        let named = fields.iter().position(|(n, _)| n == name);
        exact
            .map(|i| (i, true))
            .or(named.map(|i| (i, false)))
            .map(|(i, value_matches)| StaticMatch {
                index: i as u64,
                value_matches,
            })
    };
    assert_eq!(fields.len(), 99);
    for (name, value) in &fields {
        assert_eq!(static_find(name, value), scan(name, value));
        assert_eq!(static_find(name, b"elsewhere"), scan(name, b"elsewhere"));
    }
    assert_eq!(static_find(b"x-unknown", b""), None);
}

/// Reads a QPACK prefix integer of `prefix` bits.
fn prefix_int(buf: &mut &[u8], prefix: u32) -> u64 {
    let mask = (1u64 << prefix) - 1;
    let mut value = u64::from(buf[0]) & mask;
    *buf = &buf[1..];
    if value == mask {
        let mut shift = 0;
        loop {
            let b = buf[0];
            *buf = &buf[1..];
            value += u64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    value
}

/// Skips a string literal whose H bit is `1 << prefix`; returns the bit.
fn skip_string(buf: &mut &[u8], prefix: u32) -> bool {
    let huffman = buf[0] & (1 << prefix) != 0;
    let len = prefix_int(buf, prefix) as usize;
    *buf = &buf[len..];
    huffman
}

/// Required Insert Count, Base and the representation of each field line of
/// a field section, written as the capture's decoder writes them. The
/// encoded Required Insert Count is taken as unwrapped (small tables).
fn safari_representations(mut buf: &[u8]) -> (u64, u64, Vec<String>) {
    let encoded = prefix_int(&mut buf, 8);
    let ric = encoded.saturating_sub(1);
    let negative = buf[0] & 0x80 != 0;
    let delta = prefix_int(&mut buf, 7);
    let base = if negative {
        ric - delta - 1
    } else {
        ric + delta
    };
    let huff = |h: bool| if h { " huff" } else { "" };
    let mut out = Vec::new();
    while !buf.is_empty() {
        let first = buf[0];
        let repr = if first & 0x80 != 0 {
            let kind = if first & 0x40 != 0 {
                "static"
            } else {
                "dynamic"
            };
            format!("indexed {kind} {}", prefix_int(&mut buf, 6))
        } else if first & 0x40 != 0 {
            let kind = if first & 0x10 != 0 {
                "static"
            } else {
                "dynamic"
            };
            let index = prefix_int(&mut buf, 4);
            let h = skip_string(&mut buf, 7);
            format!("literal name-ref {kind} {index}{}", huff(h))
        } else if first & 0x20 != 0 {
            let hn = skip_string(&mut buf, 3);
            let hv = skip_string(&mut buf, 7);
            format!(
                "literal literal-name{}{}",
                if hn { " huff-name" } else { "" },
                if hv { " huff-value" } else { "" }
            )
        } else if first & 0x10 != 0 {
            format!("indexed post-base {}", prefix_int(&mut buf, 4))
        } else {
            let index = prefix_int(&mut buf, 3);
            let h = skip_string(&mut buf, 7);
            format!("literal post-base name-ref {index}{}", huff(h))
        };
        out.push(repr);
    }
    (ric, base, out)
}

/// The encoder-stream instructions, as in [`safari_captures::SAFARI_ENCODER`].
fn safari_instructions(mut buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let h = |h: bool| if h { "H" } else { "raw" };
    while !buf.is_empty() {
        let first = buf[0];
        out.push(if first & 0x80 != 0 {
            let kind = if first & 0x40 != 0 {
                "static"
            } else {
                "dynamic"
            };
            let index = prefix_int(&mut buf, 6);
            let hv = skip_string(&mut buf, 7);
            format!("insert {kind}-name {index} {}", h(hv))
        } else if first & 0x40 != 0 {
            let hn = skip_string(&mut buf, 5);
            let hv = skip_string(&mut buf, 7);
            format!("insert literal-name {} {}", h(hn), h(hv))
        } else if first & 0x20 != 0 {
            format!("capacity {}", prefix_int(&mut buf, 5))
        } else {
            format!("duplicate {}", prefix_int(&mut buf, 5))
        });
    }
    out
}

/// A section's Required Insert Count, Base and field line representations.
type Encoded = (u64, u64, Vec<String>);

/// Runs a captured Safari connection through a [`NeqoEncoder`] under
/// [`InsertPolicy::Apple`](super::neqo::InsertPolicy::Apple) whose insert
/// window is `window` field sections, against the capture server's
/// settings (table 4096 bytes, 16 blocked streams): every section as
/// encoded, and the encoder-stream instructions.
fn encode_safari_capture(
    sections: &[safari_captures::SafariSection],
    window: usize,
) -> (Vec<Encoded>, Vec<String>) {
    let mut encoder = NeqoEncoder::apple(16383, Huffman::IfShorter, window);
    encoder.set_qpack_settings(4096, 16).unwrap();
    encoder.send_encoder_updates().unwrap();
    let mut instructions = encoder.take_instructions();
    let mut encoded = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        let lines: Vec<(&[u8], &[u8])> = section
            .lines
            .iter()
            .map(|(n, v, _)| (n.as_bytes(), v.as_bytes()))
            .collect();
        let mut out = Vec::new();
        encoder.encode_header_block(&lines, 4 * i as u64 + 4, &mut out);
        instructions.extend(encoder.take_instructions());
        encoded.push(safari_representations(&out));
    }
    (encoded, safari_instructions(&instructions))
}

/// What the capture shows for each section.
fn captured_sections(sections: &[safari_captures::SafariSection]) -> Vec<Encoded> {
    sections
        .iter()
        .map(|s| {
            let reprs = s.lines.iter().map(|(_, _, r)| r.to_string()).collect();
            (s.ric, s.base, reprs)
        })
        .collect()
}

/// Safari's QPACK encoder reproduces the ten field sections and the encoder
/// stream of the connection captured from Safari 27.0.
#[test]
fn safari_qpack() {
    use safari_captures::{SAFARI_ENCODER, SAFARI_SECTIONS};
    let (encoded, instructions) = encode_safari_capture(SAFARI_SECTIONS, 3);
    for (i, (got, expected)) in encoded
        .iter()
        .zip(captured_sections(SAFARI_SECTIONS))
        .enumerate()
    {
        assert_eq!(*got, expected, "section {i}");
    }
    assert_eq!(instructions, SAFARI_ENCODER);
}

/// The eleven field sections and the encoder stream of Safari 26.5 on macOS
/// 26.5.1 fix the window at three sections: with four, `sec-fetch-dest:
/// document` of the first section would be inserted in the fifth, which
/// Safari sent as a literal.
#[test]
fn safari_265_qpack() {
    use safari_captures::{SAFARI_265_ENCODER, SAFARI_265_SECTIONS};
    let (encoded, instructions) = encode_safari_capture(SAFARI_265_SECTIONS, 3);
    for (i, (got, expected)) in encoded
        .iter()
        .zip(captured_sections(SAFARI_265_SECTIONS))
        .enumerate()
    {
        assert_eq!(*got, expected, "section {i}");
    }
    assert_eq!(instructions, SAFARI_265_ENCODER);

    let (four, _) = encode_safari_capture(SAFARI_265_SECTIONS, 4);
    assert_eq!(four[..4], encoded[..4]);
    assert_ne!(four[4], encoded[4]);
}
