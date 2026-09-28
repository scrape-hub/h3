//! Records the STREAM frames quinn puts into packets, from quinn-proto's
//! trace events, so that tests can check how stream data and FINs are
//! packed on the wire.
//!
//! The recorder is installed as the subscriber of single threads: the one
//! that calls [`FrameRecorder::record`] and the threads of a runtime from
//! [`FrameRecorder::runtime`]. Run the endpoint to observe there, and its
//! peer on other threads.

use std::{
    cell::RefCell,
    fmt,
    sync::{Arc, Mutex},
};

use tracing::{
    field::{Field, Visit},
    span, Event, Subscriber,
};
use tracing_subscriber::{
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
    Layer,
};

/// A STREAM frame as quinn-proto wrote it into a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentStreamFrame {
    /// Number of the packet that carries the frame.
    pub packet: u64,
    /// The QUIC stream ID.
    pub stream: u64,
    pub offset: u64,
    pub len: u64,
    pub fin: bool,
}

/// Collects [`SentStreamFrame`]s; see the module documentation.
#[derive(Clone, Default)]
pub struct FrameRecorder(Arc<Mutex<Vec<SentStreamFrame>>>);

thread_local! {
    /// The recorder of a runtime thread from [`FrameRecorder::runtime`].
    static RECORDING: RefCell<Option<tracing::subscriber::DefaultGuard>> = const { RefCell::new(None) };
}

impl FrameRecorder {
    /// Runs `f` with the recorder as the current thread's subscriber.
    pub fn record<R>(&self, f: impl FnOnce() -> R) -> R {
        let subscriber = tracing_subscriber::registry().with(self.clone());
        tracing::subscriber::with_default(subscriber, f)
    }

    /// A multi-threaded runtime whose threads record into this recorder.
    pub fn runtime(&self, worker_threads: usize) -> tokio::runtime::Runtime {
        let recorder = self.clone();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .on_thread_start(move || {
                let subscriber = tracing_subscriber::registry().with(recorder.clone());
                let guard = tracing::subscriber::set_default(subscriber);
                RECORDING.with(|recording| *recording.borrow_mut() = Some(guard));
            })
            .on_thread_stop(|| {
                RECORDING.with(|recording| recording.borrow_mut().take());
            })
            .build()
            .unwrap()
    }

    /// Forgets the frames recorded so far.
    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// All frames recorded, in the order they were sent.
    pub fn all(&self) -> Vec<SentStreamFrame> {
        self.0.lock().unwrap().clone()
    }

    /// The frames recorded for `stream`, in the order they were sent.
    pub fn frames(&self, stream: u64) -> Vec<SentStreamFrame> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|frame| frame.stream == stream)
            .cloned()
            .collect()
    }
}

/// The packet number of a `send` span of quinn-proto's packet builder.
struct PacketNumber(u64);

#[derive(Default)]
struct Fields {
    message: Option<String>,
    pn: Option<u64>,
    id: Option<String>,
    off: Option<u64>,
    len: Option<u64>,
    fin: Option<bool>,
}

impl Visit for Fields {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "pn" => self.pn = Some(value),
            "off" => self.off = Some(value),
            "len" => self.len = Some(value),
            _ => {}
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "fin" {
            self.fin = Some(value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message = Some(format!("{:?}", value)),
            "id" => self.id = Some(format!("{:?}", value)),
            _ => {}
        }
    }
}

/// The stream ID quinn displays as `client bidirectional stream 0` and the
/// like.
fn parse_stream_id(display: &str) -> u64 {
    let words: Vec<&str> = display.split(' ').collect();
    let initiator = match words[0] {
        "client" => 0,
        "server" => 1,
        other => panic!("unexpected stream initiator {}", other),
    };
    let dir = match words[1] {
        "bidirectional" => 0,
        "unidirectional" => 2,
        other => panic!("unexpected stream direction {}", other),
    };
    let index: u64 = words[3].parse().expect("stream index");
    index * 4 + dir + initiator
}

impl<S> Layer<S> for FrameRecorder
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        if !attrs.metadata().target().starts_with("quinn_proto")
            || attrs.metadata().name() != "send"
        {
            return;
        }
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        if let (Some(pn), Some(span)) = (fields.pn, ctx.span(id)) {
            span.extensions_mut().insert(PacketNumber(pn));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if !event.metadata().target().starts_with("quinn_proto") {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.message.as_deref() != Some("STREAM") {
            return;
        }
        let packet = ctx
            .event_scope(event)
            .and_then(|mut scope| {
                scope.find_map(|span| span.extensions().get::<PacketNumber>().map(|pn| pn.0))
            })
            .expect("STREAM frame outside of a packet");
        self.0.lock().unwrap().push(SentStreamFrame {
            packet,
            stream: parse_stream_id(fields.id.as_deref().expect("stream id")),
            offset: fields.off.expect("offset"),
            len: fields.len.expect("length"),
            fin: fields.fin.expect("fin"),
        });
    }
}
