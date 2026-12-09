//! A fingerprinted client over quinn on the loopback interface: against
//! h3's server, against a QPACK server with a dynamic table, and with 0-RTT.

use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::future;
use http::{Request, Response, StatusCode};
use quinn::crypto::rustls::QuicClientConfig;

use crate::{
    client,
    error::{Code, ConnectionError, LocalError, StreamError},
    fingerprint::{
        chromium::ChromiumEncoder,
        decoder::{Decoded, Decoder},
        state::State,
        tests::{self as fp_tests, captures::*},
        wire, ClientFingerprint, ConnectionClose, FieldLines, GreaseFrame, Huffman, PeerSettings,
        QpackDecoder, QpackEncoder, StreamTypeTiming, UniStream,
    },
    quic::ConnectionErrorIncoming,
    server,
    tests::get_stream_blocking,
};

use super::{
    frame_recorder::{FrameRecorder, SentStreamFrame},
    h3_quinn, init_tracing, Pair,
};

fn request(path: &str) -> Request<()> {
    Request::get(format!("https://localhost{}", path))
        .header("user-agent", "Mozilla/5.0 (fingerprint test)")
        .header("accept", "text/html,application/xhtml+xml")
        .header("x-custom-header", "some value")
        .header("cookie", "a=1; b=2")
        .header("priority", "u=0, i")
        .body(())
        .unwrap()
}

/// The field lines `request(path)` becomes with `fingerprint`.
fn expected_lines(fingerprint: &ClientFingerprint, path: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let pseudo = |p| match p {
        crate::fingerprint::PseudoHeader::Method => (":method", "GET".to_string()),
        crate::fingerprint::PseudoHeader::Scheme => (":scheme", "https".to_string()),
        crate::fingerprint::PseudoHeader::Authority => (":authority", "localhost".to_string()),
        crate::fingerprint::PseudoHeader::Path => (":path", path.to_string()),
        _ => unreachable!(),
    };
    let crumbled = matches!(
        fingerprint.qpack.encoder,
        crate::fingerprint::QpackEncoder::Chromium {
            cookie_crumbling: true,
            ..
        }
    );
    let mut lines: Vec<(String, String)> = fingerprint
        .pseudo_order
        .iter()
        .map(|p| {
            let (n, v) = pseudo(*p);
            (n.to_string(), v)
        })
        .collect();
    for (n, v) in [
        ("user-agent", "Mozilla/5.0 (fingerprint test)"),
        ("accept", "text/html,application/xhtml+xml"),
        ("x-custom-header", "some value"),
    ] {
        lines.push((n.to_string(), v.to_string()));
    }
    if crumbled {
        lines.push(("cookie".into(), "a=1".into()));
        lines.push(("cookie".into(), "b=2".into()));
    } else {
        lines.push(("cookie".into(), "a=1; b=2".into()));
    }
    lines.push(("priority".into(), "u=0, i".into()));
    lines
        .into_iter()
        .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
        .collect()
}

#[test]
fn client_types_stay_send() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<client::SendRequest<h3_quinn::OpenStreams, Bytes>>();
    sync::<client::SendRequest<h3_quinn::OpenStreams, Bytes>>();
    send::<client::Connection<h3_quinn::Connection, Bytes>>();
    send::<client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>();
}

/// `fingerprint` with a fixed GREASE seed.
fn seeded(mut fingerprint: ClientFingerprint) -> ClientFingerprint {
    fingerprint.rng_seed = Some(7);
    fingerprint
}

/// `fingerprint` with a fixed GREASE seed, closing the connection at once
/// when the last `SendRequest` is dropped, so that a test that is not about
/// the end of the connection does not wait for Chrome's idle timeout.
fn preset(fingerprint: ClientFingerprint) -> ClientFingerprint {
    let mut fingerprint = seeded(fingerprint);
    fingerprint.close_on_drop = ConnectionClose::firefox();
    fingerprint
}

async fn h3_server_round_trip(fingerprint: ClientFingerprint) {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, mut send_request) = client::builder()
            .fingerprint(fingerprint)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .expect("client");
        let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

        for path in ["/one", "/two"] {
            let mut stream = send_request.send_request(request(path)).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = stream.recv_data().await.unwrap().unwrap();
            assert_eq!(body.chunk(), b"hello");
            assert!(stream.recv_data().await.unwrap().is_none());
        }
        // h3's server advertises no dynamic table.
        let settings = send_request.peer_settings().expect("server settings");
        assert_eq!(settings.get(0x01), None);
        drop(send_request);
        driver.await.unwrap();
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        for path in ["/one", "/two"] {
            let (request, mut stream) = get_stream_blocking(&mut incoming).await.expect("accept");
            assert_eq!(request.uri().path(), path);
            // Regular fields keep the order of the request.
            let names: Vec<_> = request.headers().keys().map(|k| k.as_str()).collect();
            assert_eq!(
                names,
                [
                    "user-agent",
                    "accept",
                    "x-custom-header",
                    "cookie",
                    "priority"
                ]
            );
            stream
                .send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream.send_data(Bytes::from("hello")).await.unwrap();
            stream.finish().await.unwrap();
        }
        let _ = incoming.accept().await;
    };

    tokio::join!(client_fut, server_fut);
}

#[tokio::test]
async fn chrome_against_h3_server() {
    h3_server_round_trip(preset(ClientFingerprint::chrome())).await;
}

#[tokio::test]
async fn firefox_against_h3_server() {
    h3_server_round_trip(preset(ClientFingerprint::firefox())).await;
}

#[tokio::test]
async fn safari_against_h3_server() {
    h3_server_round_trip(preset(ClientFingerprint::safari())).await;
}

/// Reads a QUIC varint from the front of `buf`, if complete.
fn take_varint(buf: &mut Vec<u8>) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    buf.drain(..len);
    Some(v)
}

/// Reads frames from a request stream until a HEADERS frame is complete.
async fn read_headers(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        let mut peek = buf.clone();
        if let (Some(ty), Some(len)) = (take_varint(&mut peek), take_varint(&mut peek)) {
            if peek.len() >= len as usize {
                let payload = peek[..len as usize].to_vec();
                buf.drain(..buf.len() - peek.len() + len as usize);
                if ty == 0x01 {
                    return Some(payload);
                }
                continue;
            }
        }
        match recv.read_chunk(usize::MAX, true).await.ok()? {
            Some(chunk) => buf.extend_from_slice(&chunk.bytes),
            None => return None,
        }
    }
}

/// The settings of a control stream (after its type), once its SETTINGS
/// frame is complete.
fn client_settings(control: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut buf = control.to_vec();
    let (ty, len) = (take_varint(&mut buf)?, take_varint(&mut buf)? as usize);
    assert_eq!(ty, 0x04, "SETTINGS first");
    if buf.len() < len {
        return None;
    }
    let mut payload = buf[..len].to_vec();
    let mut settings = Vec::new();
    while !payload.is_empty() {
        settings.push((take_varint(&mut payload)?, take_varint(&mut payload)?));
    }
    Some(settings)
}

/// What the QPACK server saw from the client.
#[derive(Default)]
struct Seen {
    control: Vec<u8>,
    encoder: Vec<u8>,
    decoder: Vec<u8>,
    requests: Vec<(u64, FieldLines)>,
    /// The field sections of the HEADERS frames, as received.
    sections: Vec<Vec<u8>>,
}

/// QPACK state of the server: a decoder for requests, an encoder for
/// responses.
struct ServerQpack {
    decoder: Decoder,
    encoder: ChromiumEncoder,
}

/// A minimal HTTP/3 server with a QPACK dynamic table in both directions.
/// Each response's encoder instructions are sent after its HEADERS frame,
/// so the client has to wait for them. Returns how the connection ended.
async fn qpack_server(
    conn: quinn::Connection,
    seen: Arc<Mutex<Seen>>,
    requests: usize,
) -> quinn::ConnectionError {
    let qpack = Arc::new(Mutex::new(ServerQpack {
        decoder: Decoder::new(QpackDecoder::Chromium, 65536, 100),
        encoder: ChromiumEncoder::new(65536, Huffman::IfShorter, false),
    }));

    let mut control = conn.open_uni().await.unwrap();
    let mut settings = vec![0x00];
    settings.extend(wire::settings_frame(
        &[(0x01, 65536), (0x06, 65536), (0x07, 100)],
        None,
        &mut wire::Rng::new(Some(1)),
    ));
    control.write_all(&settings).await.unwrap();
    let mut encoder_stream = conn.open_uni().await.unwrap();
    encoder_stream.write_all(&[0x02]).await.unwrap();
    let mut decoder_stream = conn.open_uni().await.unwrap();
    decoder_stream.write_all(&[0x03]).await.unwrap();

    // The client's unidirectional streams.
    let uni = {
        let (conn, seen, qpack) = (conn.clone(), seen.clone(), qpack.clone());
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let (seen, qpack) = (seen.clone(), qpack.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut ty = None;
                    while let Ok(Some(chunk)) = recv.read_chunk(usize::MAX, true).await {
                        buf.extend_from_slice(&chunk.bytes);
                        if ty.is_none() {
                            ty = take_varint(&mut buf);
                        }
                        let data = std::mem::take(&mut buf);
                        let mut seen = seen.lock().unwrap();
                        match ty {
                            Some(0x00) => seen.control.extend(data),
                            Some(0x02) => {
                                seen.encoder.extend(&data);
                                let mut qpack = qpack.lock().unwrap();
                                qpack.decoder.on_encoder_stream_data(&data).unwrap();
                            }
                            Some(0x03) => {
                                seen.decoder.extend(&data);
                                let mut qpack = qpack.lock().unwrap();
                                let mut input = data.as_slice();
                                while let Some(&first) = input.first() {
                                    let prefix = if first & 0x80 != 0 { 7 } else { 6 };
                                    let (_, value) =
                                        wire::get_int(&mut input, prefix).unwrap().unwrap();
                                    if first & 0x80 != 0 {
                                        qpack.encoder.on_header_acknowledgement(value).unwrap();
                                    } else if first & 0x40 != 0 {
                                        qpack.encoder.on_stream_cancellation(value);
                                    } else {
                                        qpack.encoder.on_insert_count_increment(value).unwrap();
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        })
    };

    let mut configured = false;
    for _ in 0..requests {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let stream_id = u64::from(recv.id());
        let mut buf = Vec::new();
        let section = read_headers(&mut recv, &mut buf).await.expect("HEADERS");
        let fields = loop {
            let decoded = qpack.lock().unwrap().decoder.decode(stream_id, &section);
            match decoded.unwrap() {
                Decoded::Fields(fields) => break fields,
                Decoded::Blocked(_) => tokio::time::sleep(Duration::from_millis(2)).await,
            }
        };
        {
            let mut seen = seen.lock().unwrap();
            seen.requests.push((stream_id, fields));
            seen.sections.push(section.clone());
        }
        let acks = qpack.lock().unwrap().decoder.take_instructions();
        decoder_stream.write_all(&acks).await.unwrap();

        if !configured {
            // The response encoder follows the client's QPACK settings.
            let settings = loop {
                if let Some(settings) = client_settings(&seen.lock().unwrap().control) {
                    break settings;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let mut qpack = qpack.lock().unwrap();
            for (id, value) in settings {
                qpack.encoder.on_setting(id, value).unwrap();
            }
            configured = true;
        }

        let (section, instructions) = {
            let mut qpack = qpack.lock().unwrap();
            let mut section = Vec::new();
            qpack.encoder.encode_header_list(
                stream_id,
                &[
                    (&b":status"[..], &b"200"[..]),
                    (&b"content-type"[..], &b"text/plain"[..]),
                    (&b"x-server-header"[..], &b"dynamic value"[..]),
                ],
                0,
                &mut section,
            );
            (section, qpack.encoder.take_instructions())
        };
        let mut frame = Vec::new();
        wire::put_varint(&mut frame, 0x01);
        wire::put_varint(&mut frame, section.len() as u64);
        frame.extend(section);
        let _ = send.write_all(&frame).await;
        // The client blocks on the response until the inserts arrive.
        tokio::time::sleep(Duration::from_millis(20)).await;
        encoder_stream.write_all(&instructions).await.unwrap();
        let _ = send.write_all(&[0x00, 0x05]).await;
        let _ = send.write_all(b"hello").await;
        let _ = send.finish();
    }
    let closed = conn.closed().await;
    uni.abort();
    closed
}

async fn qpack_round_trip(fingerprint: ClientFingerprint) {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let seen = Arc::new(Mutex::new(Seen::default()));

    let server = {
        let seen = seen.clone();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            qpack_server(conn, seen, 3).await;
        })
    };

    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint.clone())
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

    for path in ["/one", "/two"] {
        let mut stream = send_request.send_request(request(path)).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-server-header"], "dynamic value");
        let body = stream.recv_data().await.unwrap().unwrap();
        assert_eq!(body.chunk(), b"hello");
        assert!(stream.recv_data().await.unwrap().is_none());
    }
    // A request abandoned before its response: Stream Cancellation.
    let mut stream = send_request.send_request(request("/three")).await.unwrap();
    stream.finish().await.unwrap();
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let settings = send_request.peer_settings().expect("server settings");
    assert_eq!(settings.get(0x01), Some(65536));

    {
        let seen = seen.lock().unwrap();
        // The server decoded each request to the lines the fingerprint
        // prescribes, through the client's dynamic table.
        assert_eq!(seen.requests.len(), 3);
        for ((stream_id, fields), path) in seen.requests.iter().zip(["/one", "/two", "/three"]) {
            assert_eq!(
                *fields,
                expected_lines(&fingerprint, path),
                "stream {}",
                stream_id
            );
        }
        // Every encoder sets the dynamic table capacity first, to the smaller of what the
        // server allows (65536, this test's own server SETTINGS) and the client's own ceiling
        // (also 65536 for Chrome/Firefox, but lower for Safari, which never grows its table
        // past its own capacity regardless of what a server offers).
        let ceiling = match fingerprint.qpack.encoder {
            QpackEncoder::Static { .. } => unreachable!("this test always uses a dynamic table"),
            QpackEncoder::Chromium {
                max_table_capacity, ..
            }
            | QpackEncoder::Neqo {
                max_table_capacity, ..
            }
            | QpackEncoder::Apple {
                max_table_capacity, ..
            } => max_table_capacity,
        };
        let mut expected_capacity = Vec::new();
        wire::put_int(&mut expected_capacity, 5, 0b001, ceiling.min(65536));
        assert_eq!(
            &seen.encoder[..expected_capacity.len()],
            &expected_capacity[..]
        );

        // Control stream: exactly what the fingerprint produces.
        let mut state = State::new(fingerprint.clone(), None).unwrap();
        state.start().unwrap();
        let mut control = state.take(UniStream::Control);
        control.remove(0); // type, consumed by the server
        if let Some(style) = fingerprint.priority_update {
            let value: &[u8] = match style {
                crate::fingerprint::PriorityUpdate::Quiche => b"u=0, i",
                crate::fingerprint::PriorityUpdate::Neqo => b"u=0,i",
            };
            for stream_id in [0, 4, 8] {
                control.extend(wire::priority_update_frame(stream_id, value));
            }
        }
        assert_eq!(seen.control, control);

        // Decoder stream: Section Acknowledgments for the two responses
        // read, a Stream Cancellation for the abandoned request.
        assert!(seen.decoder.contains(&0x80), "{:02x?}", seen.decoder);
        assert!(seen.decoder.contains(&0x84), "{:02x?}", seen.decoder);
        assert!(seen.decoder.contains(&(0x40 | 8)), "{:02x?}", seen.decoder);
    }

    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn chrome_dynamic_table() {
    qpack_round_trip(preset(ClientFingerprint::chrome())).await;
}

#[tokio::test]
async fn firefox_dynamic_table() {
    qpack_round_trip(preset(ClientFingerprint::firefox())).await;
}

#[tokio::test]
async fn safari_dynamic_table() {
    qpack_round_trip(preset(ClientFingerprint::safari())).await;
}

/// Many requests from several tasks at once on a multi-threaded runtime:
/// they share the dynamic tables in both directions.
async fn concurrent_requests(fingerprint: ClientFingerprint) {
    init_tracing();
    const REQUESTS: usize = 24;
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = {
        let seen = seen.clone();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            qpack_server(conn, seen, REQUESTS).await;
        })
    };

    let (mut driver, send_request) = client::builder()
        .fingerprint(fingerprint.clone())
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

    let tasks: Vec<_> = (0..REQUESTS)
        .map(|i| {
            let mut send_request = send_request.clone();
            tokio::spawn(async move {
                let path = format!("/{}", i);
                let mut stream = send_request.send_request(request(&path)).await.unwrap();
                stream.finish().await.unwrap();
                let response = stream.recv_response().await.unwrap();
                assert_eq!(response.headers()["x-server-header"], "dynamic value");
                let body = stream.recv_data().await.unwrap().unwrap();
                assert_eq!(body.chunk(), b"hello");
                path
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }

    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.requests.len(), REQUESTS);
        for (stream_id, fields) in &seen.requests {
            let path = String::from_utf8(
                fields
                    .iter()
                    .find(|(n, _)| n == b":path")
                    .unwrap()
                    .1
                    .clone(),
            )
            .unwrap();
            assert_eq!(
                *fields,
                expected_lines(&fingerprint, &path),
                "stream {}",
                stream_id
            );
        }
    }
    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chrome_concurrent_requests() {
    concurrent_requests(preset(ClientFingerprint::chrome())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firefox_concurrent_requests() {
    concurrent_requests(preset(ClientFingerprint::firefox())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safari_concurrent_requests() {
    concurrent_requests(preset(ClientFingerprint::safari())).await;
}

/// The request whose field lines, in wire order, are `fields`.
fn capture_request(fields: &[(&str, &str)]) -> Request<()> {
    let get = |name: &str| fields.iter().find(|(n, _)| *n == name).unwrap().1;
    let mut request = Request::builder().method(get(":method")).uri(format!(
        "{}://{}{}",
        get(":scheme"),
        get(":authority"),
        get(":path")
    ));
    for (name, value) in fields.iter().filter(|(n, _)| !n.starts_with(':')) {
        request = request.header(*name, *value);
    }
    request.body(()).unwrap()
}

/// Sends the two captured requests of a browser through the client and
/// compares what the server receives with the captured bytes: control
/// stream, QPACK encoder stream and HEADERS frames. The server's SETTINGS
/// have the QPACK values www.google.com sent.
async fn matches_capture(
    fingerprint: ClientFingerprint,
    requests: [&[(&str, &str)]; 2],
    control: Vec<u8>,
    encoder: Vec<u8>,
    headers: [Vec<u8>; 2],
) {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = {
        let seen = seen.clone();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            qpack_server(conn, seen, 2).await;
        })
    };

    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint)
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    // In the captures the server's SETTINGS were known before the first
    // request.
    let settings = send_request.peer_settings_ready().await;
    assert_eq!(settings, send_request.peer_settings());
    assert!(settings.is_some());
    for fields in requests {
        let mut stream = send_request
            .send_request(capture_request(fields))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        stream.recv_response().await.unwrap();
        while stream.recv_data().await.unwrap().is_some() {}
    }

    {
        let seen = seen.lock().unwrap();
        // The server consumed the stream types.
        assert_eq!(seen.control, control[1..]);
        assert_eq!(seen.encoder, encoder[1..]);
        for (section, captured) in seen.sections.iter().zip(headers) {
            assert_eq!(fp_tests::headers_frame(section), captured);
        }
    }
    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn chrome_matches_capture() {
    let control = fp_tests::hex(CHROME_CONTROL);
    let (grease_setting, grease_frame) = fp_tests::chrome_capture_grease(&control);
    let mut chrome = preset(ClientFingerprint::chrome());
    chrome.grease_setting = Some(grease_setting);
    chrome.grease_frame = Some(grease_frame);
    matches_capture(
        chrome,
        [CHROME_FIELDS_0, CHROME_FIELDS_4],
        control,
        fp_tests::hex(CHROME_ENCODER),
        [
            fp_tests::hex(CHROME_HEADERS_0),
            fp_tests::hex(CHROME_HEADERS_4),
        ],
    )
    .await;
}

#[tokio::test]
async fn firefox_matches_capture() {
    let control = fp_tests::hex(FIREFOX_CONTROL);
    let frames = fp_tests::frames(&control[1..]);
    let mut firefox = preset(ClientFingerprint::firefox());
    firefox.grease_frame = Some(GreaseFrame::Fixed {
        frame_type: frames[1].0,
        payload: frames[1].1.clone(),
    });
    matches_capture(
        firefox,
        [FIREFOX_FIELDS_0, FIREFOX_FIELDS_4],
        control,
        fp_tests::hex(FIREFOX_ENCODER),
        [
            fp_tests::hex(FIREFOX_HEADERS_0),
            fp_tests::hex(FIREFOX_HEADERS_4),
        ],
    )
    .await;
}

/// A client endpoint whose TLS session cache outlives connections.
fn client_endpoint(pair: &Pair) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.clone()).unwrap();
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    crypto.enable_early_data = true;
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).unwrap(),
    )));
    endpoint
}

/// Serves `connections` connections of h3's server, answering every
/// request with 200 "hello".
async fn serve(endpoint: quinn::Endpoint, connections: usize) {
    for _ in 0..connections {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut incoming = server::Connection::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        while let Some((_, mut stream)) = get_stream_blocking(&mut incoming).await {
            stream
                .send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream.send_data(Bytes::from("hello")).await.unwrap();
            stream.finish().await.unwrap();
        }
    }
}

async fn get(send_request: &mut client::SendRequest<h3_quinn::OpenStreams, Bytes>) {
    let mut stream = send_request.send_request(request("/")).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(
        stream.recv_response().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(stream.recv_data().await.unwrap().unwrap().chunk(), b"hello");
}

/// A first connection that remembers the server's settings.
async fn first_connection(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    fingerprint: &ClientFingerprint,
) -> PeerSettings {
    let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint.clone())
        .build(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    get(&mut send_request).await;
    let settings = send_request.peer_settings().expect("server settings");
    drop(send_request);
    driver.await.unwrap();
    settings
}

#[tokio::test]
async fn zero_rtt_accepted() {
    init_tracing();
    let fingerprint = preset(ClientFingerprint::chrome());
    let mut pair = Pair::default();
    let server = tokio::spawn(serve(pair.server_inner(), 2));
    let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, pair.port));
    let endpoint = client_endpoint(&pair);

    let settings = first_connection(&endpoint, addr, &fingerprint).await;

    let connecting = endpoint.connect(addr, "localhost").unwrap();
    let (conn, accepted) = connecting.into_0rtt().expect("session ticket");
    let (quic, zero_rtt) = h3_quinn::Connection::new_0rtt(conn, accepted);
    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint)
        .zero_rtt_settings(settings)
        .build::<_, _, Bytes>(quic)
        .await
        .unwrap();
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    // Sent before the handshake is known to be complete.
    get(&mut send_request).await;
    assert!(zero_rtt.accepted().await);

    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn zero_rtt_rejected() {
    init_tracing();
    let fingerprint = preset(ClientFingerprint::firefox());
    let mut pair = Pair::default();
    let first_server = tokio::spawn(serve(pair.server_inner(), 1));
    let first = SocketAddr::from((Ipv6Addr::LOCALHOST, pair.port));
    // A second server that does not know the first one's sessions.
    let second_server = tokio::spawn(serve(pair.server_inner(), 1));
    let second = SocketAddr::from((Ipv6Addr::LOCALHOST, pair.port));
    let endpoint = client_endpoint(&pair);

    let settings = first_connection(&endpoint, first, &fingerprint).await;

    let connecting = endpoint.connect(second, "localhost").unwrap();
    let (conn, accepted) = connecting.into_0rtt().expect("session ticket");
    let (quic, zero_rtt) = h3_quinn::Connection::new_0rtt(conn.clone(), accepted);
    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint.clone())
        .zero_rtt_settings(settings)
        .build::<_, _, Bytes>(quic)
        .await
        .unwrap();
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut stream = send_request.send_request(request("/")).await.unwrap();

    assert!(!zero_rtt.accepted().await);
    let is_rejection = |error: &ConnectionError| {
        matches!(
            error,
            ConnectionError::Remote(ConnectionErrorIncoming::Undefined(e))
                if e.downcast_ref::<h3_quinn::ZeroRttRejected>().is_some()
        )
    };
    match stream.recv_response().await {
        Err(StreamError::ConnectionError(error)) => assert!(is_rejection(&error), "{:?}", error),
        other => panic!("{:?}", other.map(|_| ())),
    }
    // The driver ends with the rejection and leaves the QUIC connection open.
    assert!(is_rejection(&driver.await.unwrap()));
    drop(stream);
    drop(send_request);
    assert!(conn.close_reason().is_none());

    // A new h3 connection continues in 1-RTT on the same QUIC connection.
    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint)
        .build(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    get(&mut send_request).await;

    drop(send_request);
    driver.await.unwrap();
    first_server.await.unwrap();
    second_server.await.unwrap();
}

/// How the test client ends a request without a body.
#[derive(Clone, Copy)]
enum Finish {
    /// `send_request_and_finish`
    WithHeaders,
    /// `send_request`, a yield to the runtime, `finish`
    AfterYield,
}

/// Sends one request without a body and returns the STREAM frames quinn
/// sent for it, and the HEADERS frame the server received. The client runs
/// on a current-thread runtime on the test thread, which a frame recorder
/// observes; the server runs on a runtime of its own.
fn request_stream_frames(
    configure: impl FnOnce(&mut client::Builder),
    finish: Finish,
) -> (Vec<SentStreamFrame>, Vec<u8>) {
    init_tracing();
    let mut pair = Pair::default();
    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let endpoint = {
        let _runtime = server_runtime.enter();
        pair.server_inner()
    };
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = {
        let seen = seen.clone();
        server_runtime.spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            qpack_server(conn, seen, 1).await;
        })
    };

    let recorder = FrameRecorder::default();
    let client_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    recorder.record(|| {
        client_runtime.block_on(async {
            let mut builder = client::builder();
            configure(&mut builder);
            let (mut driver, mut send_request) = builder
                .build::<_, _, Bytes>(pair.client().await)
                .await
                .expect("client");
            let driver =
                tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

            let mut stream = match finish {
                Finish::WithHeaders => send_request
                    .send_request_and_finish(request("/"))
                    .await
                    .unwrap(),
                Finish::AfterYield => {
                    let mut stream = send_request.send_request(request("/")).await.unwrap();
                    tokio::task::yield_now().await;
                    stream.finish().await.unwrap();
                    stream
                }
            };
            assert_eq!(
                stream.recv_response().await.unwrap().status(),
                StatusCode::OK
            );
            while stream.recv_data().await.unwrap().is_some() {}

            drop(stream);
            drop(send_request);
            driver.await.unwrap();
            // The server ends once the client's CONNECTION_CLOSE arrived.
            server.await.unwrap();
        })
    });

    let section = seen.lock().unwrap().sections[0].clone();
    (recorder.frames(0), fp_tests::headers_frame(&section))
}

/// The request went out as one STREAM frame with the HEADERS frame and the
/// FIN, as the browsers send it.
fn assert_one_frame(frames: &[SentStreamFrame], headers: &[u8]) {
    assert_eq!(frames.len(), 1, "{:?}", frames);
    let frame = &frames[0];
    assert_eq!(
        (frame.offset, frame.len, frame.fin),
        (0, headers.len() as u64, true),
        "{:?}",
        frame
    );
}

#[test]
fn chrome_sends_headers_and_fin_in_one_frame() {
    let (frames, headers) = request_stream_frames(
        |builder| {
            builder.fingerprint(preset(ClientFingerprint::chrome()));
        },
        Finish::WithHeaders,
    );
    assert_one_frame(&frames, &headers);
}

#[test]
fn firefox_sends_headers_and_fin_in_one_frame() {
    let (frames, headers) = request_stream_frames(
        |builder| {
            builder.fingerprint(preset(ClientFingerprint::firefox()));
        },
        Finish::WithHeaders,
    );
    assert_one_frame(&frames, &headers);
}

#[test]
fn safari_sends_headers_and_fin_in_one_frame() {
    let (frames, headers) = request_stream_frames(
        |builder| {
            builder.fingerprint(preset(ClientFingerprint::safari()));
        },
        Finish::WithHeaders,
    );
    assert_one_frame(&frames, &headers);
}

#[test]
fn plain_client_sends_headers_and_fin_in_one_frame() {
    let (frames, headers) = request_stream_frames(
        |builder| {
            builder.send_grease(false);
        },
        Finish::WithHeaders,
    );
    assert_one_frame(&frames, &headers);
}

/// What `send_request_and_finish` avoids: when quinn transmits between
/// `send_request` and `finish`, the FIN follows in a STREAM frame of its
/// own.
#[test]
fn fin_after_a_transmit_goes_out_alone() {
    let (frames, headers) = request_stream_frames(
        |builder| {
            builder.fingerprint(preset(ClientFingerprint::chrome()));
        },
        Finish::AfterYield,
    );
    let len = headers.len() as u64;
    let shape: Vec<_> = frames.iter().map(|f| (f.offset, f.len, f.fin)).collect();
    assert_eq!(shape, [(0, len, false), (len, 0, true)]);
    assert!(frames[1].packet > frames[0].packet);
}

/// How the test client ends its connection.
#[derive(Clone, Copy)]
enum End {
    /// Drop the last `SendRequest`.
    Drop,
    /// `SendRequest::close_connection`, then drop it.
    Shutdown,
}

/// Sends one request, ends the connection as `end` says and returns how
/// the connection ended for the server (quinn reports the CONNECTION_CLOSE
/// frame that arrived, or a timeout if none did) and what the client's
/// connection driver returned. `idle_timeout` is the server's, which both
/// sides use.
async fn end_of_connection(
    fingerprint: ClientFingerprint,
    idle_timeout: Option<Duration>,
    end: End,
) -> (quinn::ConnectionError, ConnectionError) {
    init_tracing();
    let mut pair = Pair::default();
    if let Some(timeout) = idle_timeout {
        pair.with_timeout(timeout);
    }
    let endpoint = pair.server_inner();
    let server = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        qpack_server(conn, Arc::new(Mutex::new(Seen::default())), 1).await
    });

    let (mut driver, mut send_request) = client::builder()
        .fingerprint(fingerprint)
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut stream = send_request
        .send_request_and_finish(request("/"))
        .await
        .unwrap();
    stream.recv_response().await.unwrap();
    while stream.recv_data().await.unwrap().is_some() {}
    drop(stream);
    if let End::Shutdown = end {
        send_request.close_connection();
    }
    drop(send_request);

    (server.await.unwrap(), driver.await.unwrap())
}

/// An application CONNECTION_CLOSE (frame type 0x1d) with `code` and
/// `reason` arrived.
fn assert_application_close(closed: &quinn::ConnectionError, code: Code, reason: &[u8]) {
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code.into_inner(), code.value());
            assert_eq!(&close.reason[..], reason);
        }
        other => panic!("{:?}", other),
    }
}

#[tokio::test]
async fn firefox_closes_with_h3_no_error_and_no_reason() {
    for end in [End::Drop, End::Shutdown] {
        let (closed, driver) =
            end_of_connection(seeded(ClientFingerprint::firefox()), None, end).await;
        assert_application_close(&closed, Code::H3_NO_ERROR, b"");
        assert!(driver.is_h3_no_error(), "{:?}", driver);
    }
}

#[tokio::test]
async fn chrome_closes_with_net_error_at_shutdown() {
    let (closed, driver) =
        end_of_connection(seeded(ClientFingerprint::chrome()), None, End::Shutdown).await;
    // A transport CONNECTION_CLOSE (0x1c) with NO_ERROR and frame type 0
    // (which quinn reads as none).
    match &closed {
        quinn::ConnectionError::ConnectionClosed(close) => {
            assert_eq!(close.error_code, quinn::TransportErrorCode::NO_ERROR);
            assert_eq!(close.frame_type, None);
            assert_eq!(&close.reason[..], b"70:net error");
        }
        other => panic!("{:?}", other),
    }
    assert!(driver.is_h3_no_error(), "{:?}", driver);
}

#[tokio::test]
async fn chrome_leaves_the_connection_to_the_idle_timeout() {
    let (closed, driver) = end_of_connection(
        seeded(ClientFingerprint::chrome()),
        Some(Duration::from_millis(300)),
        End::Drop,
    )
    .await;
    // No CONNECTION_CLOSE arrived.
    assert!(
        matches!(closed, quinn::ConnectionError::TimedOut),
        "{:?}",
        closed
    );
    assert!(matches!(driver, ConnectionError::Timeout), "{:?}", driver);
}

/// Safari pairs Chrome's drop behavior (leave the connection to the idle
/// timeout) with Firefox's shutdown one (H3_NO_ERROR, no reason).
#[tokio::test]
async fn safari_leaves_the_connection_to_the_idle_timeout_on_drop() {
    let (closed, driver) = end_of_connection(
        seeded(ClientFingerprint::safari()),
        Some(Duration::from_millis(300)),
        End::Drop,
    )
    .await;
    assert!(
        matches!(closed, quinn::ConnectionError::TimedOut),
        "{:?}",
        closed
    );
    assert!(matches!(driver, ConnectionError::Timeout), "{:?}", driver);
}

#[tokio::test]
async fn safari_closes_with_h3_no_error_and_no_reason_at_shutdown() {
    let (closed, driver) =
        end_of_connection(seeded(ClientFingerprint::safari()), None, End::Shutdown).await;
    assert_application_close(&closed, Code::H3_NO_ERROR, b"");
    assert!(driver.is_h3_no_error(), "{:?}", driver);
}

#[tokio::test]
async fn connection_close_is_configurable() {
    let mut fingerprint = seeded(ClientFingerprint::chrome());
    fingerprint.close_on_drop = ConnectionClose::Application {
        code: Code::H3_REQUEST_CANCELLED,
        reason: "done".to_string(),
    };
    let (closed, _) = end_of_connection(fingerprint.clone(), None, End::Drop).await;
    assert_application_close(&closed, Code::H3_REQUEST_CANCELLED, b"done");

    fingerprint.close_on_shutdown = ConnectionClose::Transport {
        code: 0x1,
        frame_type: Some(0x08),
        reason: "bye".to_string(),
    };
    let (closed, driver) = end_of_connection(fingerprint, None, End::Shutdown).await;
    match &closed {
        quinn::ConnectionError::ConnectionClosed(close) => {
            assert_eq!(close.error_code, quinn::TransportErrorCode::INTERNAL_ERROR);
            assert_eq!(format!("{:?}", close.frame_type), "Some(Type(08))");
            assert_eq!(&close.reason[..], b"bye");
        }
        other => panic!("{:?}", other),
    }
    assert!(!driver.is_h3_no_error(), "{:?}", driver);

    // Without a fingerprint, as upstream.
    for end in [End::Drop, End::Shutdown] {
        let (closed, _) = end_of_connection(ClientFingerprint::new(Vec::new()), None, end).await;
        assert_application_close(&closed, Code::H3_NO_ERROR, b"Connection closed by client");
    }
}

/// When a test server ends a response stream.
#[derive(Clone, Copy)]
enum Fin {
    /// Together with the HEADERS frame.
    WithHeaders,
    /// After the given time.
    After(Duration),
    /// Not while the connection lasts.
    Never,
}

/// Answers each request with a HEADERS frame holding `:status: 200` from
/// the static table, followed by the given bytes, and ends the stream as
/// the response says. Records what the client's QPACK decoder stream sends.
async fn head_server(
    conn: quinn::Connection,
    decoder: Arc<Mutex<Vec<u8>>>,
    responses: Vec<(&'static [u8], Fin)>,
) {
    let uni = {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let decoder = decoder.clone();
                tokio::spawn(async move {
                    let (mut ty, mut buf) = (None, Vec::new());
                    while let Ok(Some(chunk)) = recv.read_chunk(usize::MAX, true).await {
                        buf.extend_from_slice(&chunk.bytes);
                        if ty.is_none() {
                            ty = take_varint(&mut buf);
                        }
                        if ty == Some(0x03) {
                            decoder.lock().unwrap().extend(buf.drain(..));
                        }
                    }
                });
            }
        })
    };
    let mut open = Vec::new();
    for (body, fin) in responses {
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        read_headers(&mut recv, &mut Vec::new())
            .await
            .expect("HEADERS");
        let mut response = vec![0x01, 0x03, 0x00, 0x00, 0xc0 | 25];
        response.extend_from_slice(body);
        send.write_all(&response).await.unwrap();
        match fin {
            Fin::WithHeaders => send.finish().unwrap(),
            Fin::After(delay) => {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                });
            }
            Fin::Never => open.push(send),
        }
    }
    let _ = conn.closed().await;
    uni.abort();
}

/// A fingerprinted client sends a Stream Cancellation for an abandoned
/// request only if the response's FIN has not arrived, as quiche does: not
/// for a response without a body dropped after its head (as for HEAD), nor
/// for one stopped after its FIN arrived.
#[tokio::test]
async fn stream_cancellation_only_without_fin() {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let decoder = Arc::new(Mutex::new(Vec::new()));
    let server = {
        let decoder = decoder.clone();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let responses = vec![
                (&b""[..], Fin::WithHeaders),
                (b"", Fin::After(Duration::from_millis(20))),
                (b"", Fin::Never),
            ];
            head_server(conn, decoder, responses).await
        })
    };

    let (mut driver, mut send_request) = client::builder()
        .fingerprint(preset(ClientFingerprint::chrome()))
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

    // Stream 0: dropped after the head, the FIN came with it.
    let mut stream = send_request
        .send_request_and_finish(request("/"))
        .await
        .unwrap();
    assert_eq!(
        stream.recv_response().await.unwrap().status(),
        StatusCode::OK
    );
    drop(stream);
    // Stream 4: stopped once the FIN has arrived.
    let mut stream = send_request
        .send_request_and_finish(request("/"))
        .await
        .unwrap();
    stream.recv_response().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.stop_sending(Code::H3_REQUEST_CANCELLED);
    drop(stream);
    // Stream 8: dropped before its FIN.
    let mut stream = send_request
        .send_request_and_finish(request("/"))
        .await
        .unwrap();
    stream.recv_response().await.unwrap();
    drop(stream);

    // Only stream 8 is cancelled (0x40 | 8).
    for _ in 0..200 {
        if !decoder.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*decoder.lock().unwrap(), [0x48]);

    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

/// Waiting for the server's settings ends when the connection fails before
/// they arrive, and at once for a client without fingerprint.
#[tokio::test]
async fn peer_settings_ready_ends_with_the_connection() {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    // A server that never opens its control stream.
    let server = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        conn.close(0x100u32.into(), b"");
    });

    let (mut driver, send_request) = client::builder()
        .fingerprint(preset(ClientFingerprint::firefox()))
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
    let settings = tokio::time::timeout(Duration::from_secs(5), send_request.peer_settings_ready())
        .await
        .expect("not woken");
    assert_eq!(settings, None);
    server.await.unwrap();
    drop(send_request);
    driver.await.unwrap();

    let mut pair = Pair::default();
    let mut server = pair.server();
    let server = tokio::spawn(async move {
        let _conn = server.next().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let (_driver, send_request) = client::new(pair.client().await).await.unwrap();
    assert_eq!(send_request.peer_settings_ready().await, None);
    server.await.unwrap();
}

/// A DATA frame without payload, as Cloudflare sends at the end of every
/// response, neither ends the body nor leaves the stream to be cancelled.
#[tokio::test]
async fn empty_data_frames_are_skipped() {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let decoder = Arc::new(Mutex::new(Vec::new()));
    let server = {
        let decoder = decoder.clone();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let responses = vec![
                // "hello", then an empty DATA frame and the FIN.
                (&b"\x00\x05hello\x00\x00"[..], Fin::WithHeaders),
                // An empty DATA frame between "hel" and "lo".
                (b"\x00\x03hel\x00\x00\x00\x02lo", Fin::WithHeaders),
                (b"", Fin::Never),
            ];
            head_server(conn, decoder, responses).await
        })
    };

    let (mut driver, mut send_request) = client::builder()
        .fingerprint(preset(ClientFingerprint::chrome()))
        .build::<_, _, Bytes>(pair.client().await)
        .await
        .expect("client");
    let driver = tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

    for _ in 0..2 {
        let mut stream = send_request
            .send_request_and_finish(request("/"))
            .await
            .unwrap();
        stream.recv_response().await.unwrap();
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let part = chunk.chunk().to_vec();
                chunk.advance(part.len());
                body.extend(part);
            }
        }
        assert_eq!(body, b"hello");
        drop(stream);
    }
    // Stream 8, dropped before its FIN, shows that cancellations get
    // through; streams 0 and 4 ended and are not cancelled.
    let mut stream = send_request
        .send_request_and_finish(request("/"))
        .await
        .unwrap();
    stream.recv_response().await.unwrap();
    drop(stream);
    for _ in 0..200 {
        if !decoder.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*decoder.lock().unwrap(), [0x48]);

    drop(send_request);
    driver.await.unwrap();
    server.await.unwrap();
}

/// A fingerprint that cannot be sent fails `build` instead of panicking,
/// and the server learns why.
#[tokio::test]
async fn invalid_fingerprint_fails_the_build() {
    init_tracing();
    let mut pair = Pair::default();
    let endpoint = pair.server_inner();
    let server = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        conn.closed().await
    });

    let mut chrome = preset(ClientFingerprint::chrome());
    chrome.settings.push((0x01, 1 << 62));
    let built = client::builder()
        .fingerprint(chrome)
        .build::<_, _, Bytes>(pair.client().await)
        .await;
    match built {
        Err(ConnectionError::Local {
            error: LocalError::Application { code, .. },
        }) => assert_eq!(code, Code::H3_SETTINGS_ERROR),
        Err(other) => panic!("{:?}", other),
        Ok(_) => panic!("built a connection"),
    }
    let closed = server.await.unwrap();
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code.into_inner(),
                Code::H3_SETTINGS_ERROR.value()
            );
        }
        other => panic!("{:?}", other),
    }
}

/// How often the frames of a request, or the bytes the unidirectional
/// streams send when the connection starts, went out in several packets.
#[derive(Debug, Default)]
struct Splits {
    /// Rounds in which any of the following happened.
    rounds: usize,
    /// A request's HEADERS frame and FIN in more than one STREAM frame.
    fin: usize,
    /// PRIORITY_UPDATE or encoder instructions of a request in a packet
    /// without the request.
    uni: usize,
    /// The first bytes of the unidirectional streams in several packets.
    start: usize,
    /// A request's encoder instructions on the wrong side of its HEADERS
    /// frame within the packet.
    order: usize,
}

/// Connects `rounds` times on a multi-threaded runtime, driven from a thread
/// outside the runtime as an application's `main` would, and sends a
/// request right after connecting and another one later. Counts the rounds
/// in which frames that belong together went out in several packets.
fn packets_on_a_multi_threaded_runtime(fingerprint: ClientFingerprint, rounds: usize) -> Splits {
    init_tracing();
    let recorder = FrameRecorder::default();
    let client_runtime = recorder.runtime(4);
    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    // The bytes the control stream sends at the start (the seed makes them
    // the same every time), and the most the encoder stream sends before
    // the first request: its type and a Set Dynamic Table Capacity.
    let control_start = {
        let mut state = State::new(fingerprint.clone(), None).unwrap();
        state.start().unwrap();
        state.take(UniStream::Control).len() as u64
    };
    const ENCODER_START: u64 = 5;
    let stream_id = |kind| {
        let index = fingerprint
            .streams
            .open_order
            .iter()
            .position(|k| *k == kind)
            .unwrap();
        2 + 4 * index as u64
    };
    let (control, encoder, decoder) = (
        stream_id(UniStream::Control),
        stream_id(UniStream::QpackEncoder),
        stream_id(UniStream::QpackDecoder),
    );

    let mut splits = Splits::default();
    for _ in 0..rounds {
        let mut pair = Pair::default();
        let endpoint = {
            let _runtime = server_runtime.enter();
            pair.server_inner()
        };
        let server = server_runtime.spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            qpack_server(conn, Arc::new(Mutex::new(Seen::default())), 2).await
        });
        recorder.clear();
        recorder.record(|| {
            client_runtime.block_on(async {
                let (mut driver, mut send_request) = client::builder()
                    .fingerprint(fingerprint.clone())
                    .build::<_, _, Bytes>(pair.client().await)
                    .await
                    .expect("client");
                let driver =
                    tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });
                for path in ["/one", "/two"] {
                    if path == "/two" {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let mut stream = send_request
                        .send_request_and_finish(request(path))
                        .await
                        .unwrap();
                    stream.recv_response().await.unwrap();
                    while stream.recv_data().await.unwrap().is_some() {}
                }
                drop(send_request);
                driver.await.unwrap();
                server.await.unwrap();
            })
        });

        let requests: Vec<_> = [0, 4].iter().map(|&id| recorder.frames(id)).collect();
        let fin = requests
            .iter()
            .any(|frames| frames.len() != 1 || !frames[0].fin || frames[0].offset != 0);
        let request_packets: Vec<u64> = requests.iter().flatten().map(|f| f.packet).collect();
        // Request data on the control and encoder streams is what follows
        // their first bytes; it has to share a packet with its request.
        let uni = recorder
            .frames(control)
            .iter()
            .filter(|f| f.offset + f.len > control_start)
            .chain(
                recorder
                    .frames(encoder)
                    .iter()
                    .filter(|f| f.offset + f.len > ENCODER_START),
            )
            .any(|f| !request_packets.contains(&f.packet));
        // The streams that announce themselves at once do so in one packet.
        let mut at_start = vec![control];
        if fingerprint.streams.encoder_type == StreamTypeTiming::Immediately {
            at_start.push(encoder);
        }
        if fingerprint.streams.decoder_type == StreamTypeTiming::Immediately {
            at_start.push(decoder);
        }
        let first_packets: Vec<u64> = at_start
            .iter()
            .filter_map(|&id| recorder.frames(id).first().map(|f| f.packet))
            .collect();
        let start = first_packets.iter().any(|p| *p != first_packets[0]);
        // Within a request's packet, its encoder instructions come before
        // the HEADERS frame for Chrome and after it for Firefox.
        let all = recorder.all();
        let order = all.iter().enumerate().any(|(i, f)| {
            (f.stream == 0 || f.stream == 4)
                && all.iter().enumerate().any(|(j, e)| {
                    e.stream == encoder
                        && e.packet == f.packet
                        && e.offset + e.len > ENCODER_START
                        && (j < i) != fingerprint.streams.encoder_before_headers
                })
        });

        splits.fin += usize::from(fin);
        splits.uni += usize::from(uni);
        splits.start += usize::from(start);
        splits.order += usize::from(order);
        splits.rounds += usize::from(fin || uni || start || order);
    }
    splits
}

/// Holding back quinn's transmission while a request is written puts its
/// PRIORITY_UPDATE, encoder instructions and HEADERS frame with the FIN into
/// one packet, also for the first request right after the handshake, when
/// quinn's connection driver is busy on another thread.
///
/// These tests depend on timing: a thread that is not scheduled for longer
/// than quinn bounds a hold makes a request go out in several packets. They
/// are left out of the normal run; run them on an idle machine with
/// `cargo test -p h3 --lib -- --ignored request_frames_share_a_packet`.
#[test]
#[ignore = "timing-dependent; see the documentation"]
fn chrome_request_frames_share_a_packet() {
    let splits = packets_on_a_multi_threaded_runtime(preset(ClientFingerprint::chrome()), 30);
    assert_eq!(splits.rounds, 0, "{:?}", splits);
}

#[test]
#[ignore = "timing-dependent; see chrome_request_frames_share_a_packet"]
fn firefox_request_frames_share_a_packet() {
    let splits = packets_on_a_multi_threaded_runtime(preset(ClientFingerprint::firefox()), 30);
    assert_eq!(splits.rounds, 0, "{:?}", splits);
}

#[test]
#[ignore = "timing-dependent; see chrome_request_frames_share_a_packet"]
fn safari_request_frames_share_a_packet() {
    let splits = packets_on_a_multi_threaded_runtime(preset(ClientFingerprint::safari()), 30);
    assert_eq!(splits.rounds, 0, "{:?}", splits);
}
