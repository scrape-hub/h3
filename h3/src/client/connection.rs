//! Client implementation of the HTTP/3 protocol

use std::{
    marker::PhantomData,
    sync::{atomic::AtomicUsize, Arc},
    task::{Context, Poll},
};

use bytes::{Buf, BytesMut};
use futures_util::future;
use http::request;

#[cfg(feature = "tracing")]
use tracing::{info, instrument, trace};

use crate::{
    connection::{self, ConnectionInner},
    error::{
        connection_error_creators::CloseStream,
        internal_error::{ErrorOrigin, InternalConnectionError},
        Code, ConnectionError, StreamError,
    },
    fingerprint::{
        self,
        state::{lock, CancelOnDrop, Fingerprinted, PendingSection},
        ConnectionClose, PeerSettings, PseudoOrder, UniStream,
    },
    frame::FrameStream,
    proto::{frame::Frame, headers::Header, push::PushId},
    qpack,
    quic::{self, SendStream as _, StreamId},
    shared_state::{ConnectionState, SharedState},
    stream::{self, BufRecvStream, WriteBuf},
};

use super::stream::RequestStream;

/// HTTP/3 request sender
///
/// [`send_request()`] initiates a new request and will resolve when it is ready to be sent
/// to the server. Then a [`RequestStream`] will be returned to send a request body (for
/// POST, PUT methods) and receive a response. After the whole body is sent, it is necessary
/// to call [`RequestStream::finish()`] to let the server know the request transfer is complete.
/// This includes the cases where no body is sent at all.
///
/// This struct is cloneable so multiple requests can be sent concurrently.
///
/// Existing instances are atomically counted internally, so whenever all of them have been
/// dropped, the connection will be automatically closed with HTTP/3 connection error code
/// `HTTP_NO_ERROR = 0`. A fingerprinted client does what its
/// [`ClientFingerprint::close_on_drop`](crate::fingerprint::ClientFingerprint::close_on_drop)
/// says instead.
///
/// # Examples
///
/// ## Sending a request with no body
///
/// ```rust
/// # use h3::{quic, client::*};
/// # use http::{Request, Response};
/// # use bytes::Buf;
/// # async fn doc<T,B>(mut send_request: SendRequest<T, B>) -> Result<(), Box<dyn std::error::Error>>
/// # where
/// #     T: quic::OpenStreams<B>,
/// #     B: Buf,
/// # {
/// // Prepare the HTTP request to send to the server
/// let request = Request::get("https://www.example.com/").body(())?;
///
/// // Send the request to the server
/// let mut req_stream: RequestStream<_, _> = send_request.send_request(request).await?;
/// // Don't forget to end up the request by finishing the send stream.
/// req_stream.finish().await?;
/// // Receive the response
/// let response: Response<()> = req_stream.recv_response().await?;
/// // Process the response...
/// # Ok(())
/// # }
/// # pub fn main() {}
/// ```
///
/// ## Sending a request with a body and trailers
///
/// ```rust
/// # use h3::{quic, client::*};
/// # use http::{Request, Response, HeaderMap};
/// # use bytes::{Buf, Bytes};
/// # async fn doc<T,B>(mut send_request: SendRequest<T, Bytes>) -> Result<(), Box<dyn std::error::Error>>
/// # where
/// #     T: quic::OpenStreams<Bytes>,
/// # {
/// // Prepare the HTTP request to send to the server
/// let request = Request::get("https://www.example.com/").body(())?;
///
/// // Send the request to the server
/// let mut req_stream = send_request.send_request(request).await?;
/// // Send some data
/// req_stream.send_data("body".into()).await?;
/// // Prepare the trailers
/// let mut trailers = HeaderMap::new();
/// trailers.insert("trailer", "value".parse()?);
/// // Send them and finish the send stream
/// req_stream.send_trailers(trailers).await?;
/// // We don't need to finish the send stream, as `send_trailers()` did it for us
///
/// // Receive the response.
/// let response = req_stream.recv_response().await?;
/// // Process the response...
/// # Ok(())
/// # }
/// # pub fn main() {}
/// ```
///
/// [`send_request()`]: struct.SendRequest.html#method.send_request
/// [`RequestStream`]: struct.RequestStream.html
/// [`RequestStream::finish()`]: struct.RequestStream.html#method.finish
pub struct SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    pub(super) open: T,
    pub(super) conn_state: Arc<SharedState>,
    pub(super) max_field_section_size: u64, // maximum size for a header we receive
    // counts instances of SendRequest to close the connection when the last is dropped.
    pub(super) sender_count: Arc<AtomicUsize>,
    pub(super) _buf: PhantomData<fn(B)>,
    pub(super) send_grease_frame: bool,
    /// The state and unidirectional streams of a fingerprinted client; see
    /// [`Fingerprinted`].
    pub(super) fingerprint: Option<Fingerprinted<T::SendStream>>,
}

impl<T, B> ConnectionState for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.conn_state
    }
}

impl<T, B> CloseStream for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
}

impl<T, B> SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    /// Send an HTTP/3 request to the server
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn send_request(
        &mut self,
        req: http::Request<()>,
    ) -> Result<RequestStream<T::BidiStream, B>, StreamError> {
        self.send(req, false).await
    }

    /// Send an HTTP/3 request without a body: the request stream is finished
    /// right after its HEADERS frame is handed to QUIC, without returning to
    /// the caller in between.
    ///
    /// With [`send_request()`] followed by [`RequestStream::finish()`], the
    /// QUIC implementation may transmit the HEADERS frame before the end of
    /// the stream is known, and the FIN goes out later in a STREAM frame of
    /// its own. Browsers send a body-less request as one STREAM frame that
    /// carries the HEADERS frame and the FIN. A fingerprinted client writes
    /// the request while holding back QUIC's transmission (see the module
    /// documentation of [`crate::fingerprint`]), which makes that certain
    /// with a QUIC implementation that supports it.
    ///
    /// The returned stream only receives the response; do not call
    /// [`RequestStream::finish()`], [`RequestStream::send_data()`] or
    /// [`RequestStream::send_trailers()`] on it.
    ///
    /// [`send_request()`]: Self::send_request
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn send_request_and_finish(
        &mut self,
        req: http::Request<()>,
    ) -> Result<RequestStream<T::BidiStream, B>, StreamError> {
        self.send(req, true).await
    }

    /// Sends the request, and finishes the stream after the HEADERS frame
    /// if `finish` is set.
    async fn send(
        &mut self,
        req: http::Request<()>,
        finish: bool,
    ) -> Result<RequestStream<T::BidiStream, B>, StreamError> {
        if let Some(error) = self.check_peer_connection_closing() {
            return Err(error);
        };

        let (parts, _) = req.into_parts();
        let request::Parts {
            method,
            uri,
            headers,
            extensions,
            ..
        } = parts;
        let pseudo_order = extensions.get::<PseudoOrder>().cloned();
        let headers = Header::request(method, uri, headers, extensions).map_err(|_e| {
            self.handle_connection_error_on_stream(InternalConnectionError {
                code: Code::H3_INTERNAL_ERROR,
                message: "Failed to build request headers".to_string(),
            })
        })?;

        if let Some(fp) = self.fingerprint.clone() {
            return self
                .send_request_fingerprinted(fp, headers, pseudo_order, finish)
                .await;
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
        //= type=implication
        //# A
        //# client MUST send only a single request on a given stream.
        let mut stream = future::poll_fn(|cx| self.open.poll_open_bidi(cx))
            .await
            .map_err(|e| self.handle_quic_stream_error(e))?;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
        //= type=TODO
        //# Characters in field names MUST be
        //# converted to lowercase prior to their encoding.

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.1
        //= type=TODO
        //# To allow for better compression efficiency, the Cookie header field
        //# ([COOKIES]) MAY be split into separate field lines, each with one or
        //# more cookie-pairs, before compression.

        let mut block = BytesMut::new();
        let mem_size = qpack::encode_stateless(&mut block, headers).map_err(|_e| {
            self.handle_connection_error_on_stream(InternalConnectionError {
                code: Code::H3_INTERNAL_ERROR,
                message: "Failed to encode headers".to_string(),
            })
        })?;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
        //# An implementation that
        //# has received this parameter SHOULD NOT send an HTTP message header
        //# that exceeds the indicated size, as the peer will likely refuse to
        //# process it.
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
        //# An HTTP implementation MUST NOT send frames or requests that would be
        //# invalid based on its current understanding of the peer's settings.
        let peer_max_field_section_size = self.settings().max_field_section_size;
        if mem_size > peer_max_field_section_size {
            return Err(StreamError::HeaderTooBig {
                actual_size: mem_size,
                max_size: peer_max_field_section_size,
            });
        }

        stream::write(&mut stream, Frame::Headers(block.freeze()))
            .await
            .map_err(|e| self.handle_quic_stream_error(e))?;

        let mut request_stream = RequestStream {
            inner: connection::RequestStream::new(
                FrameStream::with_shared(BufRecvStream::new(stream), self.conn_state.clone()),
                self.max_field_section_size,
                self.conn_state.clone(),
                self.send_grease_frame,
            ),
        };
        // send the grease frame only once
        self.send_grease_frame = false;
        if finish {
            request_stream.finish().await?;
        }
        Ok(request_stream)
    }

    /// Close the connection at once, as the client does when it shuts down:
    /// as [`ClientFingerprint::close_on_shutdown`] says, with upstream's
    /// application close (`H3_NO_ERROR`) for a client without fingerprint.
    /// The connection driver sends the close; requests still open fail.
    ///
    /// A fingerprint that leaves connections to the idle timeout at shutdown
    /// ([`ConnectionClose::IdleTimeout`]) sends nothing here.
    ///
    /// [`ClientFingerprint::close_on_shutdown`]: crate::fingerprint::ClientFingerprint::close_on_shutdown
    pub fn close_connection(&self) {
        self.end_connection(true);
    }

    /// Ends the connection as the fingerprint says for a client that shuts
    /// down (`shutdown`) or drops its last `SendRequest`.
    fn end_connection(&self, shutdown: bool) {
        let close = match self.conn_state.fingerprint() {
            Some(state) => lock(state).connection_close(shutdown),
            None => ConnectionClose::upstream(),
        };
        match close {
            // The connection ends when its idle timeout expires.
            ConnectionClose::IdleTimeout => {}
            ConnectionClose::Application { code, reason } => {
                self.set_conn_error_and_wake(InternalConnectionError::new(code, reason));
            }
            ConnectionClose::Transport {
                code,
                frame_type,
                reason,
            } => {
                self.set_conn_error_and_wake(ErrorOrigin::TransportClose {
                    code,
                    frame_type,
                    reason,
                });
            }
        }
    }

    /// The server's settings once its SETTINGS frame arrived, to be
    /// remembered for 0-RTT (see
    /// [`Builder::zero_rtt_settings`](super::Builder::zero_rtt_settings)).
    /// Only a fingerprinted client records them.
    pub fn peer_settings(&self) -> Option<PeerSettings> {
        self.conn_state
            .fingerprint()
            .and_then(|state| lock(state).peer_settings())
    }

    /// Waits for the server's SETTINGS frame and returns what
    /// [`Self::peer_settings`] returns then. `None` without a fingerprint
    /// or if the connection fails first. The connection driver has to be
    /// polled for the settings to arrive; bound the wait with a timeout.
    pub async fn peer_settings_ready(&self) -> Option<PeerSettings> {
        future::poll_fn(|cx| self.poll_peer_settings(cx)).await
    }

    /// Polls for the server's settings; see [`Self::peer_settings_ready`].
    pub fn poll_peer_settings(&self, cx: &mut Context<'_>) -> Poll<Option<PeerSettings>> {
        let Some(state) = self.conn_state.fingerprint() else {
            return Poll::Ready(None);
        };
        let mut state = lock(state);
        if let Some(settings) = state.peer_settings() {
            return Poll::Ready(Some(settings));
        }
        // The closed check and the parking of `cx`'s waker on a miss happen
        // under the same lock as `on_peer_settings`/`close`'s wake, so a
        // connection error set right in between can never park a waker that
        // nothing will wake again.
        if state.wait_for_settings(cx.waker()) {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    }

    /// `send_request` of a fingerprinted client: the field section comes
    /// from the connection's QPACK encoder, and its encoder-stream
    /// instructions and PRIORITY_UPDATE frame are handed to QUIC in the
    /// order of the fingerprint. With `finish`, the stream is finished
    /// right after the HEADERS frame.
    async fn send_request_fingerprinted(
        &mut self,
        fp: Fingerprinted<T::SendStream>,
        headers: Header,
        pseudo_order: Option<PseudoOrder>,
        finish: bool,
    ) -> Result<RequestStream<T::BidiStream, B>, StreamError> {
        let lines = match pseudo_order {
            Some(PseudoOrder(order)) => headers.lines(&order),
            None => headers.lines(lock(&fp.state).pseudo_order()),
        };

        // RFC 9114 section 4.2.2: a header section larger than the peer's
        // limit is not sent.
        let mem_size = fingerprint::field_section_size(&lines);
        let peer_max_field_section_size = self.settings().max_field_section_size;
        if mem_size > peer_max_field_section_size {
            return Err(StreamError::HeaderTooBig {
                actual_size: mem_size,
                max_size: peer_max_field_section_size,
            });
        }

        // RFC 9114 section 4.1: one request per stream.
        let mut stream = future::poll_fn(|cx| self.open.poll_open_bidi(cx))
            .await
            .map_err(|e| self.handle_quic_stream_error(e))?;
        let stream_id = stream.send_id().into_inner();

        // QUIC transmits the request's frames once all are written, so that
        // they share a packet as in the browsers. The hold starts before the
        // encoder queues anything, as the connection driver may write queued
        // bytes to QUIC at any time. It stays held across the stream write
        // and (with `finish`) `poll_finish` below. Bounding how long that can
        // block, including releasing it early once a write needs peer flow
        // control (including the local send-window cap) to proceed, is the
        // QUIC implementation's job (see `OpenStreams::hold_transmit`'s doc).
        let hold = self.open.hold_transmit();
        let (frame, encoder_first) = {
            let mut state = lock(&fp.state);
            (
                state.encode_request(stream_id, &lines),
                state.encoder_before_headers(),
            )
        };
        let pending = PendingSection::new(self.conn_state.clone(), stream_id);
        let first: &[UniStream] = if encoder_first {
            &[UniStream::Control, UniStream::QpackEncoder]
        } else {
            &[UniStream::Control]
        };
        self.flush_fingerprint(&fp, first).await?;

        // The whole frame in one write, so that QUIC does not see its header
        // without its payload.
        stream::write(&mut stream, WriteBuf::raw(frame))
            .await
            .map_err(|e| self.handle_quic_stream_error(e))?;
        pending.sent();
        if finish {
            // Before anything else, so that the FIN is known when QUIC
            // builds a STREAM frame from the HEADERS frame.
            future::poll_fn(|cx| stream.poll_finish(cx))
                .await
                .map_err(|e| self.handle_quic_stream_error(e))?;
        }

        if !encoder_first {
            self.flush_fingerprint(&fp, &[UniStream::QpackEncoder])
                .await?;
        }
        drop(hold);

        let mut inner = connection::RequestStream::new(
            FrameStream::new(BufRecvStream::new(stream)),
            self.max_field_section_size,
            self.conn_state.clone(),
            false,
        );
        inner.qpack_cancel = Some(CancelOnDrop::new(self.conn_state.clone(), stream_id));
        Ok(RequestStream { inner })
    }

    /// Hands what waits for `which` to QUIC; the connection driver writes
    /// what QUIC does not take at once.
    async fn flush_fingerprint(
        &mut self,
        fp: &Fingerprinted<T::SendStream>,
        which: &[UniStream],
    ) -> Result<(), StreamError> {
        let result =
            future::poll_fn(|cx| Poll::Ready(lock(&fp.uni).poll_flush(&fp.state, which, cx))).await;
        match result {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Pending => {
                self.waker().wake();
                Ok(())
            }
            Poll::Ready(Err(error)) => Err(self.handle_error_on_stream(error.into())),
        }
    }
}

impl<T, B> Clone for SendRequest<T, B>
where
    T: quic::OpenStreams<B> + Clone,
    B: Buf,
{
    fn clone(&self) -> Self {
        self.sender_count
            .fetch_add(1, std::sync::atomic::Ordering::Release);

        Self {
            conn_state: self.conn_state.clone(),
            open: self.open.clone(),
            max_field_section_size: self.max_field_section_size,
            sender_count: self.sender_count.clone(),
            _buf: PhantomData,
            send_grease_frame: self.send_grease_frame,
            fingerprint: self.fingerprint.clone(),
        }
    }
}

impl<T, B> Drop for SendRequest<T, B>
where
    T: quic::OpenStreams<B>,
    B: Buf,
{
    fn drop(&mut self) {
        if self
            .sender_count
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.end_connection(false);
        }
    }
}

/// Client connection driver
///
/// Maintains the internal state of an HTTP/3 connection, including control and QPACK.
/// It needs to be polled continuously via [`poll_close()`]. On connection closure, this
/// will resolve to `Ok(())` if the peer sent `HTTP_NO_ERROR`, or `Err()` if a connection-level
/// error occurred.
///
/// [`shutdown()`] initiates a graceful shutdown of this connection. After calling it, no request
/// initiation will be further allowed. Then [`poll_close()`] will resolve when all ongoing requests
/// and push streams complete. Finally, a connection closure with `HTTP_NO_ERROR` code will be
/// sent to the server.
///
/// # Examples
///
/// ## Drive a connection concurrently
///
/// ```rust
/// # use bytes::Buf;
/// # use futures_util::future;
/// # use h3::{client::*, quic};
/// # use tokio::task::JoinHandle;
/// # async fn doc<C, B>(mut connection: Connection<C, B>)
/// #    -> JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>
/// # where
/// #    C: quic::Connection<B> + Send + 'static,
/// #    C::SendStream: Send + 'static,
/// #    C::RecvStream: Send + 'static,
/// #    B: Buf + Send + 'static,
/// # {
/// // Run the driver on a different task
/// tokio::spawn(async move {
///     future::poll_fn(|cx| connection.poll_close(cx)).await;
///     Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// })
/// # }
/// ```
///
/// ## Shutdown a connection gracefully
///
/// ```rust
/// # use bytes::Buf;
/// # use futures_util::future;
/// # use h3::quic;
/// # use h3::client::Connection;
/// # use h3::client::SendRequest;
/// # use tokio::{self, sync::oneshot, task::JoinHandle};
/// # async fn doc<C, B>(mut connection: Connection<C, B>)
/// #    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
/// # where
/// #    C: quic::Connection<B> + Send + 'static,
/// #    C::SendStream: Send + 'static,
/// #    C::RecvStream: Send + 'static,
/// #    B: Buf + Send + 'static,
/// # {
/// // Prepare a channel to stop the driver thread
/// let (shutdown_tx, shutdown_rx) = oneshot::channel();
///
/// // Run the driver on a different task
/// let driver = tokio::spawn(async move {
///     tokio::select! {
///         // Drive the connection
///         closed = future::poll_fn(|cx| connection.poll_close(cx)) => closed,
///         // Listen for shutdown condition
///         max_streams = shutdown_rx => {
///             // Initiate shutdown
///             connection.shutdown(max_streams?);
///             // Wait for ongoing work to complete
///             future::poll_fn(|cx| connection.poll_close(cx)).await
///         }
///     };
///
///     Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// });
///
/// // Do client things, wait for close condition...
///
/// // Initiate shutdown
/// shutdown_tx.send(2);
/// // Wait for the connection to be closed
/// driver.await?
/// # }
/// ```
/// [`poll_close()`]: struct.Connection.html#method.poll_close
/// [`shutdown()`]: struct.Connection.html#method.shutdown
pub struct Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// TODO: breaking encapsulation for RFC9298.
    pub inner: ConnectionInner<C, B>,
    // Has a GOAWAY frame been sent? If so, this PushId is the last we are willing to accept.
    pub(super) sent_closing: Option<PushId>,
    // Has a GOAWAY frame been received? If so, this is StreamId the last the remote will accept.
    pub(super) recv_closing: Option<StreamId>,
}

impl<C, B> ConnectionState for Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.inner.shared
    }
}

impl<C, B> Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Initiate a graceful shutdown, accepting `max_push` potentially in-flight server pushes
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn shutdown(&mut self, _max_push: usize) -> Result<(), ConnectionError> {
        // TODO: Calculate remaining pushes once server push is implemented.
        self.inner.shutdown(&mut self.sent_closing, PushId(0)).await
    }

    /// Wait until the connection is closed
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn wait_idle(&mut self) -> ConnectionError {
        future::poll_fn(|cx| self.poll_close(cx)).await
    }

    /// Maintain the connection state until it is closed
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionError> {
        while let Poll::Ready(result) = self.inner.poll_control(cx) {
            match result {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# When a 0-RTT QUIC connection is being used, the initial value of each
                //# server setting is the value used in the previous session.  Clients
                //# SHOULD store the settings the server provided in the HTTP/3
                //# connection where resumption information was provided, but they MAY
                //# opt not to store settings in certain cases (e.g., if the session
                //# ticket is received before the SETTINGS frame).

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# A client MUST comply
                //# with stored settings -- or default values if no values are stored --
                //# when attempting 0-RTT.

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
                //= type=TODO
                //# Once a server has provided new settings,
                //# clients MUST comply with those values.
                Ok(Frame::Settings(_)) => {
                    #[cfg(feature = "tracing")]
                    trace!("Got settings");
                }

                Ok(Frame::Goaway(id)) => {
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.6
                    //# The GOAWAY frame is always sent on the control stream.  In the
                    //# server-to-client direction, it carries a QUIC stream ID for a client-
                    //# initiated bidirectional stream encoded as a variable-length integer.
                    //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
                    //# of any other type as a connection error of type H3_ID_ERROR.
                    if !StreamId::from(id).is_request() {
                        return Poll::Ready(self.inner.handle_connection_error(
                            InternalConnectionError::new(
                                Code::H3_ID_ERROR,
                                format!("non-request StreamId in a GoAway frame: {}", id),
                            ),
                        ));
                    }
                    if let Err(err) = self.inner.process_goaway(&mut self.recv_closing, id) {
                        return Poll::Ready(err);
                    }

                    #[cfg(feature = "tracing")]
                    info!("Server initiated graceful shutdown, last: StreamId({})", id);
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
                //# If a PUSH_PROMISE frame is received on the control stream, the client
                //# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
                //# A client MUST treat the
                //# receipt of a MAX_PUSH_ID frame as a connection error of type
                //# H3_FRAME_UNEXPECTED.
                Ok(frame) => {
                    return Poll::Ready(self.inner.handle_connection_error(
                        InternalConnectionError::new(
                            Code::H3_FRAME_UNEXPECTED,
                            format!("on client control stream: {:?}", frame),
                        ),
                    ));
                }
                Err(connection_error) => {
                    return Poll::Ready(connection_error);
                }
            }
        }

        // After the control stream, as SETTINGS may have produced QPACK
        // encoder instructions.
        if let Err(error) = self.inner.poll_fingerprint(cx) {
            return Poll::Ready(error);
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.1
        //# Clients MUST treat
        //# receipt of a server-initiated bidirectional stream as a connection
        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
        //# been negotiated.
        if self.inner.poll_accept_bi(cx).is_ready() {
            return Poll::Ready(
                self.inner
                    .handle_connection_error(InternalConnectionError::new(
                        Code::H3_STREAM_CREATION_ERROR,
                        "client received a server-initiated bidirectional stream".to_string(),
                    )),
            );
        }

        Poll::Pending
    }
}
