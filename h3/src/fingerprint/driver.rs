//! The connection-level work of a fingerprinted client: opening and writing
//! the unidirectional streams, reading the server's QPACK streams, decoding
//! field sections with the dynamic table.

use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_util::{future, ready};

use crate::{
    connection::{ConnectionInner, RequestStream},
    error::{
        connection_error_creators::CloseRawQuicConnection,
        internal_error::{ErrorOrigin, InternalConnectionError},
        Code, ConnectionError,
    },
    qpack,
    quic::{self, StreamErrorIncoming},
    shared_state::ConnectionState,
    stream::AcceptedRecvStream,
};

use super::state::{lock, Fingerprinted, SharedUniStreams, UniStreams};
use super::UniStream;

/// The client's unidirectional streams and the order in which they were
/// opened.
pub(crate) type Opened<S> = (UniStreams<S>, Vec<UniStream>);

/// Opens the unidirectional streams of a fingerprinted client in the
/// configured order; streams missing from it follow.
pub(crate) async fn open_uni_streams<C, B>(
    conn: &mut C,
    state: &Mutex<super::state::State>,
) -> Result<Opened<C::SendStream>, ConnectionError>
where
    C: quic::Connection<B>,
    B: Buf,
{
    let order = {
        let order = lock(state).open_order();
        let mut all = Vec::with_capacity(3);
        for kind in order.into_iter().chain([
            UniStream::Control,
            UniStream::QpackEncoder,
            UniStream::QpackDecoder,
        ]) {
            if !all.contains(&kind) {
                all.push(kind);
            }
        }
        all
    };

    let mut opened = Vec::with_capacity(3);
    for &kind in &order {
        match future::poll_fn(|cx| conn.poll_open_send(cx)).await {
            Ok(stream) => opened.push((kind, stream)),
            Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error }) => {
                return Err(conn.handle_quic_error_raw(connection_error));
            }
            Err(error) => {
                // RFC 9114 section 6.2.1 and RFC 9204 section 4.2: losing the control or
                // a QPACK stream is a connection error of type H3_CLOSED_CRITICAL_STREAM.
                return Err(
                    conn.close_raw_connection_with_h3_error(InternalConnectionError::new(
                        Code::H3_CLOSED_CRITICAL_STREAM,
                        format!("could not open the {:?} stream: {}", kind, error),
                    )),
                );
            }
        }
    }
    let mut take = |kind| {
        let index = opened
            .iter()
            .position(|(k, _)| *k == kind)
            .expect("every stream is opened");
        opened.swap_remove(index).1
    };
    let streams = UniStreams::new(
        take(UniStream::Control),
        take(UniStream::QpackEncoder),
        take(UniStream::QpackDecoder),
    );
    Ok((streams, order))
}

impl<C, B> ConnectionInner<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Writes what the client sends when the connection starts, the
    /// streams in `order`. `fp` is `self.fingerprint`, already known `Some`
    /// by the caller (`ConnectionInner::new_fingerprinted`, right after
    /// setting it).
    pub(crate) async fn start_fingerprint(
        &mut self,
        fp: &Fingerprinted<<C::OpenStreams as quic::OpenStreams<B>>::SendStream>,
        order: &[UniStream],
    ) -> Result<(), ConnectionError> {
        // SETTINGS the server sent with its handshake flight are applied
        // before the first write, as the browsers have processed them by then.
        self.poll_peer_settings_now()?;

        // RFC 9114 section 7.2.4.2: SETTINGS go out without waiting for data
        // from the peer. The streams' first bytes share a packet, as in the
        // browsers.
        let hold = self.conn.hold_transmit();
        let started = lock(&fp.state).start();
        if let Err(error) = started {
            return Err(self.handle_connection_error(error));
        }
        // What QUIC does not take now is written by the connection driver.
        let flushed =
            future::poll_fn(|cx| Poll::Ready(self.poll_flush_fingerprint(cx, order))).await;
        drop(hold);
        flushed
    }

    /// The state and unidirectional streams of a fingerprinted client, for
    /// `SendRequest` to keep alongside its own copy.
    #[allow(clippy::type_complexity)]
    pub(crate) fn fingerprint_streams(
        &self,
    ) -> Option<Fingerprinted<<C::OpenStreams as quic::OpenStreams<B>>::SendStream>> {
        self.fingerprint.clone()
    }

    /// Processes a SETTINGS frame the server has already sent, without
    /// waiting for one.
    ///
    /// Polls with a no-op waker, since no `Context` is available at its own
    /// call site (`start_fingerprint`, an async fn body, before any real
    /// poll). This silently replaces whatever waker the control stream had
    /// registered for a previous, real poll; it is only safe because the
    /// connection driver re-polls the control stream with its own real
    /// waker on every later poll (`ConnectionInner::poll_control`, driven
    /// from `client/connection.rs`'s main poll loop). Do not call this
    /// without the driver being polled again afterward.
    fn poll_peer_settings_now(&mut self) -> Result<(), ConnectionError> {
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        while !self.got_peer_settings {
            match self.poll_control(&mut cx) {
                // The first frame is SETTINGS, poll_control rejects any other.
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => break,
            }
        }
        Ok(())
    }

    /// Drives the QPACK side of a fingerprinted client: reads the server's
    /// encoder and decoder streams and writes what waits for the client's
    /// unidirectional streams. Does nothing for other connections.
    pub(crate) fn poll_fingerprint(&mut self, cx: &mut Context<'_>) -> Result<(), ConnectionError> {
        let Some(fp) = self.fingerprint.clone() else {
            return Ok(());
        };
        self.poll_accept_recv(cx)?;
        self.poll_peer_qpack_stream(cx, true, &fp.state)?;
        self.poll_peer_qpack_stream(cx, false, &fp.state)?;
        self.poll_flush_fingerprint(
            cx,
            &[
                UniStream::Control,
                UniStream::QpackEncoder,
                UniStream::QpackDecoder,
            ],
        )
    }

    /// Sends a GOAWAY frame on the control stream of a fingerprinted client.
    /// `fp` is `self.fingerprint`, already known `Some` by the caller
    /// (`shutdown`, which only calls this once it has checked).
    pub(crate) async fn goaway_fingerprinted(
        &mut self,
        fp: Fingerprinted<<C::OpenStreams as quic::OpenStreams<B>>::SendStream>,
        id: u64,
    ) -> Result<(), ConnectionError> {
        lock(&fp.state).goaway(id);
        let result =
            future::poll_fn(|cx| lock(&fp.uni).poll_flush(&fp.state, &[UniStream::Control], cx))
                .await;
        result.map_err(|error| self.handle_connection_error(error))
    }

    /// Writes what waits for `streams`, as far as QUIC takes it.
    fn poll_flush_fingerprint(
        &mut self,
        cx: &mut Context<'_>,
        streams: &[UniStream],
    ) -> Result<(), ConnectionError> {
        let Some(fp) = self.fingerprint.clone() else {
            return Ok(());
        };
        let result = lock(&fp.uni).poll_flush(&fp.state, streams, cx);
        match result {
            Poll::Ready(Err(error)) => Err(self.handle_connection_error(error)),
            _ => Ok(()),
        }
    }

    /// Reads the server's QPACK encoder (`encoder`) or decoder stream.
    fn poll_peer_qpack_stream(
        &mut self,
        cx: &mut Context<'_>,
        encoder: bool,
        state: &Mutex<super::state::State>,
    ) -> Result<(), ConnectionError> {
        let slot = if encoder {
            &mut self.qpack_streams.encoder_recv
        } else {
            &mut self.qpack_streams.decoder_recv
        };
        let stream = match slot {
            Some(AcceptedRecvStream::Encoder(stream) | AcceptedRecvStream::Decoder(stream)) => {
                stream
            }
            _ => return Ok(()),
        };
        let name = if encoder { "encoder" } else { "decoder" };
        let outcome: Result<(), ErrorOrigin> = loop {
            let mut result = Ok(());
            while let Some(chunk) = stream.buf_mut().take_first_chunk() {
                let mut state = lock(state);
                result = if encoder {
                    state.on_encoder_stream_data(&chunk)
                } else {
                    state.on_decoder_stream_data(&chunk)
                };
                if result.is_err() {
                    break;
                }
            }
            if let Err(error) = result {
                break Err(error.into());
            }
            match stream.poll_read(cx) {
                Poll::Ready(Ok(false)) => continue,
                Poll::Pending => break Ok(()),
                Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error,
                })) => break Err(connection_error.into()),
                // RFC 9204 section 4.2: closing a QPACK stream is a connection error of
                // type H3_CLOSED_CRITICAL_STREAM.
                Poll::Ready(Ok(true)) => {
                    break Err(InternalConnectionError::new(
                        Code::H3_CLOSED_CRITICAL_STREAM,
                        format!("the peer closed its QPACK {} stream", name),
                    )
                    .into())
                }
                Poll::Ready(Err(error)) => {
                    break Err(InternalConnectionError::new(
                        Code::H3_CLOSED_CRITICAL_STREAM,
                        format!("the peer's QPACK {} stream failed: {}", name, error),
                    )
                    .into())
                }
            }
        };
        outcome.map_err(|error| self.handle_connection_error(error))
    }
}

/// The streams of a fingerprinted client, shared with `SendRequest`.
pub(crate) fn share<S>(streams: UniStreams<S>) -> SharedUniStreams<S> {
    Arc::new(Mutex::new(streams))
}

impl<S, B> RequestStream<S, B>
where
    S: quic::RecvStream,
{
    /// Decodes a field section with the QPACK decoder of a fingerprinted
    /// client, waiting for the dynamic table entries it references. `state`
    /// is `self.conn_state.fingerprint()`, already known `Some` by the
    /// caller (`RequestStream::poll_trailers`/`poll_decode`, which only call
    /// this once they have checked).
    ///
    /// Errors are reported the way `qpack::decode_stateless` reports them;
    /// a QPACK or connection error has already been recorded as the
    /// connection error when this returns.
    pub(crate) fn poll_decode_fingerprinted(
        &mut self,
        cx: &mut Context<'_>,
        encoded: &Bytes,
        state: &Mutex<super::state::State>,
    ) -> Poll<Result<qpack::Decoded, qpack::DecoderError>> {
        let stream_id = self.stream.id().into_inner();
        // The closed check and the parking of `cx`'s waker on a miss happen
        // under the same lock, so a connection error set right in between
        // can never park a waker that nothing will wake again.
        let result = ready!(lock(state).poll_decode(stream_id, encoded, cx));
        match result {
            Ok(lines) => {
                let mem_size = super::field_section_size(&lines);
                // quiche and neqo acknowledge the section before checking its
                // size. The connection driver writes the decoder stream.
                if lock(state).has_pending(UniStream::QpackDecoder) {
                    self.waker().wake();
                }
                if mem_size > self.max_field_section_size {
                    return Poll::Ready(Err(qpack::DecoderError::HeaderTooLong(mem_size)));
                }
                Poll::Ready(Ok(qpack::Decoded {
                    fields: lines
                        .into_iter()
                        .map(|(name, value)| qpack::HeaderField::new(name, value))
                        .collect(),
                    dyn_ref: false,
                    mem_size,
                }))
            }
            Err(error) => {
                self.set_conn_error_and_wake(error);
                Poll::Ready(Err(qpack::DecoderError::UnexpectedEnd))
            }
        }
    }
}
