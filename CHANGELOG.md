# Changelog

Changes of this fork relative to upstream h3 0.0.8 and h3-quinn 0.0.10.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
upstream's own changes are in the `changelog-*.md` files.

## [Unreleased]

### Added

- h3: the `fingerprint` module and `client::Builder::fingerprint`, an
  opt-in client fingerprint that reproduces a client's HTTP/3 behaviour on
  the wire: SETTINGS with arbitrary and reserved settings, a reserved frame
  on the control stream, PRIORITY_UPDATE frames in the format of quiche or
  neqo (`u=0, i` or `u=0,i`), the pseudo-header order, QPACK encoders
  with the dynamic-table policies of quiche, neqo and Apple's encoder, a
  decoder with a dynamic table, and the order and timing of the
  unidirectional streams. `ClientFingerprint::chrome` and
  `ClientFingerprint::firefox` reproduce Chrome 153 and Firefox 156;
  `ClientFingerprint::safari` reproduces Safari 26.6.2 and 27.0 on macOS.
  A fingerprint with a setting or frame type outside the varint range, a
  duplicate setting or one reserved for HTTP/2 fails in `build` with
  `H3_SETTINGS_ERROR`.
- h3: `client::Builder::zero_rtt_settings` and
  `client::SendRequest::peer_settings`, to use server settings remembered
  from an earlier connection in 0-RTT; `SendRequest::peer_settings_ready`
  and `SendRequest::poll_peer_settings` wait for the server's SETTINGS
  frame and end with `None` if the connection fails first. Remembered
  settings the QPACK encoder cannot use are ignored.
- h3-quinn: `Connection::new_0rtt` and `ZeroRtt` for client connections
  that send 0-RTT data; the application decides per request whether to
  wait for the handshake. A stream opened in 0-RTT reports a rejection of
  the 0-RTT data as the connection error `ZeroRttRejected`.
- h3: `client::SendRequest::send_request_and_finish` for requests without
  a body: it finishes the stream right after handing the HEADERS frame to
  QUIC, so that the HEADERS frame and the FIN go out in one STREAM frame,
  as Chrome and Firefox send them.
- h3: `ClientFingerprint::close_on_drop` and
  `ClientFingerprint::close_on_shutdown` with `ConnectionClose`, how a
  fingerprinted client ends a connection when its last `SendRequest` is
  dropped and when the application calls the new
  `client::SendRequest::close_connection`: send nothing and leave the
  connection to its idle timeout, send an application CONNECTION_CLOSE with
  a chosen code and reason phrase, or send a transport CONNECTION_CLOSE.
  `ClientFingerprint::chrome` leaves a dropped connection to the idle
  timeout, as Chromium does, and sends Chromium's transport close
  (NO_ERROR, frame type 0, "70:net error") at shutdown;
  `ClientFingerprint::firefox` sends `H3_NO_ERROR` with no reason phrase in
  both cases, as Firefox does. `ClientFingerprint::new` keeps upstream's
  close. A transport close goes through the new
  `quic::OpenStreams::close_transport`, which by default falls back to an
  application close.
- h3: `quic::OpenStreams::hold_transmit` with `quic::TransmitHold` (by
  default no hold). A fingerprinted client holds back transmission while
  it writes a request and while its unidirectional streams send their
  first bytes, so that these go out in one packet as with the browsers.
- h3-quinn: `close_transport` and `hold_transmit` through
  `Connection::close_transport` and `Connection::hold_transmit` of the
  scrape-hub/quinn fork, which h3-quinn now requires. The workspace
  patches quinn to that fork's `koon-1.0.0` tag.

### Changed

- h3: the crate licence is now `MIT AND BSD-3-Clause`. The fingerprint's
  code ported from quiche and neqo carries their copyright notices;
  `THIRD-PARTY-NOTICES.md` and the `licenses` directory hold their licence
  texts.
- h3-quinn no longer depends on tokio-util.

### Fixed

- h3: a DATA frame without payload ended the response body.
  `RequestStream::recv_data` returned `None` for it, so a zero-length DATA
  frame in the middle of a body cut the response short, and one before the
  FIN (Cloudflare ends every response that way) left the end of the stream
  unread. Empty DATA frames are now skipped. The bug is also in
  hyperium/h3 master at 43745ad.
- h3-quinn: `RecvStream::stop_sending` and `recv_id` panicked while a
  read was pending, because the pending read held the stream. Reads are
  now started afresh on each poll (quinn's `read_chunk` is cancel-safe).
- The compiler warnings of Rust 1.95 and the findings of
  `cargo clippy --workspace --all-targets -- -D warnings` in upstream code.
  None changed behaviour.
