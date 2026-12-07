//! The Python face of the capture core: `pyscan_capture.Capture`.
//!
//! Opening happens with the GIL held, so a failure raises at once in the
//! caller, and libpcap's filter compiler (not thread-safe in older releases)
//! is never entered twice at the same time. Waiting for frames happens with
//! the GIL released, so the capture thread, other Python threads and a TUI
//! all keep running while a consumer waits.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyo3::exceptions::{PyFileNotFoundError, PyPermissionError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::engine::{Counters, Engine, Interrupt};
use crate::error::CaptureError;
use crate::pcap::{self, LiveOptions, Opened};
use crate::queue::{FrameQueue, Overflow, Pop};

const MIB: usize = 1024 * 1024;

fn to_py(error: CaptureError) -> PyErr {
    match error {
        CaptureError::LibraryMissing(m) | CaptureError::FileNotFound(m) => PyFileNotFoundError::new_err(m),
        CaptureError::PermissionDenied(m) => PyPermissionError::new_err(m),
        CaptureError::NoSuchDevice(m) | CaptureError::BadFilter(m) | CaptureError::BadFile(m) => {
            PyValueError::new_err(m)
        }
        CaptureError::Failed(m) => PyRuntimeError::new_err(m),
    }
}

/// A running capture: a thread reading libpcap into a bounded queue.
#[pyclass(module = "pyscan_capture")]
pub struct Capture {
    engine: Mutex<Option<Engine>>,
    queue: Arc<FrameQueue>,
    counters: Arc<Counters>,
    /// The device captured on (its friendly name too, where the OS has one), or the file read.
    #[pyo3(get)]
    device: String,
    /// The pcap link type of every frame (1 = Ethernet, 0 = BSD loopback, 113 = Linux "any").
    #[pyo3(get)]
    linktype: i32,
    /// The BPF filter in force, or None.
    #[pyo3(get)]
    filter: Option<String>,
    #[pyo3(get)]
    offline: bool,
}

impl Capture {
    fn start(opened: Opened, offline: bool, queue_frames: usize, queue_bytes: usize) -> PyResult<Self> {
        let queue = Arc::new(FrameQueue::new(queue_frames, queue_bytes));
        let counters = Arc::new(Counters::default());
        let overflow = if offline { Overflow::Block } else { Overflow::Drop };
        let Opened { source, breaker, device, linktype, filter } = opened;
        let interrupt: Arc<dyn Interrupt> = breaker;
        let engine =
            Engine::start(Box::new(source), Arc::clone(&queue), Arc::clone(&counters), overflow, Some(interrupt))
                .map_err(|e| PyRuntimeError::new_err(format!("Cannot start the capture thread: {e}")))?;
        Ok(Capture { engine: Mutex::new(Some(engine)), queue, counters, device, linktype, filter, offline })
    }

    fn take_engine(&self) -> Option<Engine> {
        self.engine.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

#[pymethods]
impl Capture {
    /// Open a device for live capture, now, and start capturing.
    ///
    /// `device` is a libpcap name, a Windows friendly name ("Ethernet"), or
    /// None for the default. `filters` are BPF expressions tried in order;
    /// the first that compiles for the device's link type is applied in the
    /// kernel. An empty list captures everything.
    #[staticmethod]
    #[pyo3(signature = (
        device=None, filters=Vec::new(), *, snaplen=65535, promisc=true,
        buffer_bytes=32 * MIB, timeout_ms=100, queue_frames=65_536, queue_bytes=64 * MIB,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn open_live(
        device: Option<&str>,
        filters: Vec<String>,
        snaplen: i32,
        promisc: bool,
        buffer_bytes: usize,
        timeout_ms: i32,
        queue_frames: usize,
        queue_bytes: usize,
    ) -> PyResult<Self> {
        let options = LiveOptions {
            snaplen: snaplen.clamp(64, 262_144),
            promisc,
            buffer_bytes: i32::try_from(buffer_bytes).unwrap_or(i32::MAX),
            timeout_ms: timeout_ms.clamp(1, 10_000),
        };
        let opened = pcap::open_live(device, &filters, &options).map_err(to_py)?;
        Capture::start(opened, false, queue_frames, queue_bytes)
    }

    /// Read a capture file through libpcap. Nothing is dropped: the reader
    /// waits for the consumer instead.
    #[staticmethod]
    #[pyo3(signature = (path, filters=Vec::new(), *, queue_frames=65_536, queue_bytes=64 * MIB))]
    fn open_offline(path: PathBuf, filters: Vec<String>, queue_frames: usize, queue_bytes: usize) -> PyResult<Self> {
        let text =
            path.to_str().ok_or_else(|| PyValueError::new_err(format!("{} is not valid UTF-8", path.display())))?;
        let opened = pcap::open_offline(text, &filters).map_err(to_py)?;
        Capture::start(opened, true, queue_frames, queue_bytes)
    }

    /// Up to `max_frames` frames as `(timestamp, linktype, bytes)` tuples,
    /// the shape of pyscan's frame stream, waiting at most `timeout` seconds
    /// for the first. An empty list means nothing
    /// arrived in time (a heartbeat); None means the capture is over. An error
    /// that ended the capture is raised once, after its last frame.
    #[pyo3(signature = (max_frames=1024, timeout=0.3))]
    fn next_batch<'py>(
        &self,
        py: Python<'py>,
        max_frames: usize,
        timeout: f64,
    ) -> PyResult<Option<Bound<'py, PyList>>> {
        if !timeout.is_finite() || timeout < 0.0 {
            return Err(PyValueError::new_err("timeout must be a finite number of seconds, zero or more"));
        }
        let wait = Duration::from_secs_f64(timeout.min(86_400.0));
        let queue = Arc::clone(&self.queue);
        match py.detach(move || queue.pop_batch(max_frames.max(1), wait)) {
            Pop::Frames(frames) => {
                let linktype = self.linktype;
                let items = frames.iter().map(|f| (f.ts, linktype, PyBytes::new(py, &f.data)));
                Ok(Some(PyList::new(py, items)?))
            }
            Pop::Timeout => Ok(Some(PyList::empty(py))),
            Pop::Ended(None) => Ok(None),
            Pop::Ended(Some(error)) => {
                Err(PyRuntimeError::new_err(format!("Capture on {} failed: {error}", self.device)))
            }
        }
    }

    /// Counters since the capture opened. `received`, `kernel_dropped` and
    /// `interface_dropped` are libpcap's (their exact meaning varies by
    /// platform); `captured`, `queue_dropped`, `delivered` and `queued` are
    /// this core's own.
    fn stats(&self) -> HashMap<&'static str, u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let (queued, queue_dropped, delivered) = self.queue.counters();
        HashMap::from([
            ("received", self.counters.received.load(Relaxed)),
            ("kernel_dropped", self.counters.kernel_dropped.load(Relaxed)),
            ("interface_dropped", self.counters.if_dropped.load(Relaxed)),
            ("captured", self.counters.captured.load(Relaxed)),
            ("queue_dropped", queue_dropped),
            ("delivered", delivered),
            ("queued", queued as u64),
        ])
    }

    /// Stop the capture thread and release the device. Safe to call twice.
    fn close(&self, py: Python<'_>) {
        if let Some(mut engine) = self.take_engine() {
            py.detach(move || {
                engine.stop();
            });
        }
    }

    #[getter]
    fn closed(&self) -> bool {
        self.engine.lock().unwrap_or_else(|p| p.into_inner()).is_none()
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (*_exc))]
    fn __exit__(&self, py: Python<'_>, _exc: &Bound<'_, pyo3::types::PyTuple>) -> bool {
        self.close(py);
        false
    }

    fn __repr__(&self) -> String {
        let state = if self.closed() { "closed" } else { "open" };
        let filter = self.filter.as_ref().map_or_else(|| "None".to_owned(), |f| format!("{f:?}"));
        format!("<pyscan_capture.Capture {:?} linktype={} filter={filter} {state}>", self.device, self.linktype)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if let Some(mut engine) = self.take_engine() {
            engine.stop();
        }
    }
}

/// libpcap's version string. Raises FileNotFoundError if it cannot be loaded.
#[pyfunction]
fn library_version() -> PyResult<String> {
    pcap::library_version().map_err(to_py)
}

/// Every device libpcap can capture on, as dicts: name, alias (the Windows
/// friendly name), description, loopback, up, ipv4.
#[pyfunction]
fn devices(py: Python<'_>) -> PyResult<Vec<Bound<'_, PyDict>>> {
    let mut out = Vec::new();
    for device in pcap::list_devices().map_err(to_py)? {
        let entry = PyDict::new(py);
        entry.set_item("name", &device.name)?;
        entry.set_item("alias", &device.alias)?;
        entry.set_item("description", &device.description)?;
        entry.set_item("loopback", device.is_loopback())?;
        entry.set_item("up", device.is_up())?;
        entry.set_item("ipv4", device.ipv4.iter().map(ToString::to_string).collect::<Vec<_>>())?;
        out.push(entry);
    }
    Ok(out)
}

#[pymodule]
fn pyscan_capture(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add_class::<Capture>()?;
    module.add_function(wrap_pyfunction!(library_version, module)?)?;
    module.add_function(wrap_pyfunction!(devices, module)?)?;
    Ok(())
}
