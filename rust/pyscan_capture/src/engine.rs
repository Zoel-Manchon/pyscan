//! The capture thread.
//!
//! One thread per capture reads from its source in batches (one libpcap
//! dispatch at a time, up to `DISPATCH_MAX` frames), moves each batch into the
//! bounded queue under a single lock, and every quarter of a second copies the
//! kernel's counters into atomics Python can read without touching libpcap.
//! libpcap handles are not thread-safe, so only this thread ever uses one;
//! the one exception is `pcap_breakloop`, which libpcap documents as safe to
//! call from another thread, and which `Interrupt` wraps.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::queue::{Frame, FrameQueue, Overflow};

/// Frames read per libpcap dispatch: one lock and one wake-up per batch.
pub const DISPATCH_MAX: usize = 4096;
const STATS_EVERY: Duration = Duration::from_millis(250);
/// How long `stop` waits for the thread to let go of the device.
pub const STOP_GRACE: Duration = Duration::from_secs(2);

/// The kernel's (or driver's) own counters, as libpcap reports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelStats {
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
}

/// What one read from a source produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// Frames were appended to the batch.
    Frames,
    /// Nothing arrived within the source's own timeout (or it was interrupted).
    Timeout,
    /// The source is exhausted (end of a capture file).
    Eof,
    /// The source failed; the message says why.
    Failed(String),
}

pub trait Source: Send {
    /// Append at most `max` frames to `out`.
    fn read(&mut self, max: usize, out: &mut Vec<Frame>) -> Read;
    /// The kernel's counters, if this source has any (a file has none).
    fn kernel_stats(&mut self) -> Option<KernelStats>;
}

/// Wakes a source blocked in `read`, from another thread.
pub trait Interrupt: Send + Sync {
    fn interrupt(&self);
}

#[derive(Debug, Default)]
pub struct Counters {
    /// Frames the capture thread took from libpcap.
    pub captured: AtomicU64,
    pub received: AtomicU64,
    pub kernel_dropped: AtomicU64,
    pub if_dropped: AtomicU64,
}

impl Counters {
    fn record(&self, stats: KernelStats) {
        self.received.store(stats.received, Ordering::Relaxed);
        self.kernel_dropped.store(stats.dropped, Ordering::Relaxed);
        self.if_dropped.store(stats.if_dropped, Ordering::Relaxed);
    }
}

pub struct Engine {
    queue: Arc<FrameQueue>,
    interrupt: Option<Arc<dyn Interrupt>>,
    thread: Option<JoinHandle<()>>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl Engine {
    pub fn start(
        source: Box<dyn Source>,
        queue: Arc<FrameQueue>,
        counters: Arc<Counters>,
        overflow: Overflow,
        interrupt: Option<Arc<dyn Interrupt>>,
    ) -> std::io::Result<Engine> {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let thread = thread::Builder::new().name("pyscan-capture".into()).spawn({
            let queue = Arc::clone(&queue);
            let done = Arc::clone(&done);
            move || {
                run(source, &queue, &counters, overflow);
                let (finished, signal) = &*done;
                *finished.lock().unwrap_or_else(|p| p.into_inner()) = true;
                signal.notify_all();
            }
        })?;
        Ok(Engine { queue, interrupt, thread: Some(thread), done })
    }

    /// Stop capturing and wait, at most `grace`, for the thread to release
    /// the source. True if it did; false if it is still blocked in the OS, in
    /// which case it is left to finish on its own (it exits on its next read).
    pub fn stop_within(&mut self, grace: Duration) -> bool {
        self.queue.close();
        if let Some(interrupt) = &self.interrupt {
            interrupt.interrupt();
        }
        let Some(thread) = self.thread.take() else {
            return true;
        };
        let (finished, signal) = &*self.done;
        let guard = finished.lock().unwrap_or_else(|p| p.into_inner());
        let (guard, _) =
            signal.wait_timeout_while(guard, grace, |finished| !*finished).unwrap_or_else(|p| p.into_inner());
        if *guard {
            drop(guard);
            let _ = thread.join();
            true
        } else {
            false
        }
    }

    pub fn stop(&mut self) -> bool {
        self.stop_within(STOP_GRACE)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(mut source: Box<dyn Source>, queue: &FrameQueue, counters: &Counters, overflow: Overflow) {
    let mut batch = Vec::with_capacity(DISPATCH_MAX);
    let mut last_stats = Instant::now();
    let error = loop {
        if queue.is_closed() {
            break None;
        }
        let read = source.read(DISPATCH_MAX, &mut batch);
        if !batch.is_empty() {
            counters.captured.fetch_add(batch.len() as u64, Ordering::Relaxed);
            queue.push_all(&mut batch, overflow);
        }
        match read {
            Read::Frames | Read::Timeout => {}
            Read::Eof => break None,
            Read::Failed(message) => break Some(message),
        }
        if last_stats.elapsed() >= STATS_EVERY {
            if let Some(stats) = source.kernel_stats() {
                counters.record(stats);
            }
            last_stats = Instant::now();
        }
    };
    if let Some(stats) = source.kernel_stats() {
        counters.record(stats);
    }
    // Release the device (or file) before anyone is told the capture is over.
    drop(source);
    queue.finish(error);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{Pop, MIN_BYTES};
    use std::sync::atomic::AtomicBool;

    /// A scripted source: each step is what one `read` returns.
    struct Scripted {
        steps: Vec<Step>,
        released: Arc<AtomicBool>,
        stats: KernelStats,
    }

    enum Step {
        Frames(usize),
        Timeout,
        Eof,
        Fail(&'static str),
    }

    impl Source for Scripted {
        fn read(&mut self, max: usize, out: &mut Vec<Frame>) -> Read {
            if self.steps.is_empty() {
                thread::sleep(Duration::from_millis(5));
                return Read::Timeout;
            }
            match self.steps.remove(0) {
                Step::Frames(n) => {
                    let start = self.stats.received;
                    for i in 0..n.min(max) {
                        out.push(Frame { ts: (start + i as u64) as f64, data: vec![1, 2, 3] });
                    }
                    self.stats.received += n.min(max) as u64;
                    Read::Frames
                }
                Step::Timeout => Read::Timeout,
                Step::Eof => Read::Eof,
                Step::Fail(why) => Read::Failed(why.into()),
            }
        }

        fn kernel_stats(&mut self) -> Option<KernelStats> {
            Some(self.stats)
        }
    }

    impl Drop for Scripted {
        fn drop(&mut self) {
            self.released.store(true, Ordering::SeqCst);
        }
    }

    fn start(
        steps: Vec<Step>,
        queue_frames: usize,
        overflow: Overflow,
    ) -> (Engine, Arc<FrameQueue>, Arc<Counters>, Arc<AtomicBool>) {
        let released = Arc::new(AtomicBool::new(false));
        let source = Scripted { steps, released: Arc::clone(&released), stats: KernelStats::default() };
        let queue = Arc::new(FrameQueue::new(queue_frames, MIN_BYTES));
        let counters = Arc::new(Counters::default());
        let engine =
            Engine::start(Box::new(source), Arc::clone(&queue), Arc::clone(&counters), overflow, None).unwrap();
        (engine, queue, counters, released)
    }

    fn drain(queue: &FrameQueue) -> (Vec<f64>, Option<String>) {
        let mut seen = Vec::new();
        loop {
            match queue.pop_batch(64, Duration::from_secs(5)) {
                Pop::Frames(frames) => seen.extend(frames.iter().map(|f| f.ts)),
                Pop::Timeout => panic!("the capture never ended"),
                Pop::Ended(error) => return (seen, error),
            }
        }
    }

    #[test]
    fn frames_flow_in_order_until_the_end_of_the_file() {
        let (_engine, queue, counters, released) =
            start(vec![Step::Frames(3), Step::Timeout, Step::Frames(2), Step::Eof], 100, Overflow::Block);
        let (seen, error) = drain(&queue);
        assert_eq!(seen, vec![0.0, 1.0, 2.0, 3.0, 4.0]);
        assert_eq!(error, None);
        assert_eq!(counters.captured.load(Ordering::Relaxed), 5);
        assert!(released.load(Ordering::SeqCst), "the source is released before the end is reported");
    }

    #[test]
    fn a_failing_source_reports_why_after_its_last_frame() {
        let (_engine, queue, _counters, _released) =
            start(vec![Step::Frames(1), Step::Fail("the interface went down")], 100, Overflow::Drop);
        let (seen, error) = drain(&queue);
        assert_eq!(seen, vec![0.0]);
        assert_eq!(error.as_deref(), Some("the interface went down"));
    }

    #[test]
    fn stopping_a_quiet_live_capture_releases_the_source() {
        let (mut engine, queue, _counters, released) = start(vec![], 100, Overflow::Drop);
        assert_eq!(queue.pop_batch(10, Duration::from_millis(20)), Pop::Timeout);
        assert!(engine.stop_within(Duration::from_secs(5)));
        assert!(released.load(Ordering::SeqCst));
        assert_eq!(queue.pop_batch(10, Duration::ZERO), Pop::Ended(None));
    }

    #[test]
    fn a_live_capture_nobody_reads_drops_and_counts() {
        let (mut engine, queue, counters, _released) =
            start(vec![Step::Frames(4096), Step::Frames(4096), Step::Frames(1000)], 1000, Overflow::Drop);
        let deadline = Instant::now() + Duration::from_secs(5);
        while counters.captured.load(Ordering::Relaxed) < 9192 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let (queued, dropped, delivered) = queue.counters();
        assert_eq!((queued, dropped, delivered), (1000, 8192, 0));
        assert_eq!(counters.captured.load(Ordering::Relaxed), 9192);
        assert!(engine.stop_within(Duration::from_secs(5)));
        // The kernel counters are copied on the way out.
        assert_eq!(counters.received.load(Ordering::Relaxed), 9192);
    }

    #[test]
    fn stop_asks_the_source_to_wake_up() {
        struct Flag(AtomicBool);
        impl Interrupt for Flag {
            fn interrupt(&self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let released = Arc::new(AtomicBool::new(false));
        let source = Scripted { steps: vec![], released, stats: KernelStats::default() };
        let queue = Arc::new(FrameQueue::new(10, MIN_BYTES));
        let interrupt: Arc<dyn Interrupt> = flag.clone();
        let mut engine =
            Engine::start(Box::new(source), queue, Arc::default(), Overflow::Drop, Some(interrupt)).unwrap();
        assert!(engine.stop_within(Duration::from_secs(5)));
        assert!(flag.0.load(Ordering::SeqCst));
    }

    #[test]
    fn a_source_stuck_in_the_os_does_not_hang_stop() {
        struct Stuck;
        impl Source for Stuck {
            fn read(&mut self, _max: usize, _out: &mut Vec<Frame>) -> Read {
                thread::sleep(Duration::from_millis(400));
                Read::Timeout
            }
            fn kernel_stats(&mut self) -> Option<KernelStats> {
                None
            }
        }
        let queue = Arc::new(FrameQueue::new(10, MIN_BYTES));
        let mut engine = Engine::start(Box::new(Stuck), queue, Arc::default(), Overflow::Drop, None).unwrap();
        thread::sleep(Duration::from_millis(20));
        let started = Instant::now();
        assert!(!engine.stop_within(Duration::from_millis(50)));
        assert!(started.elapsed() < Duration::from_millis(300));
    }

    #[test]
    fn an_offline_reader_waits_for_a_slow_consumer_and_loses_nothing() {
        let steps = (0..20).map(|_| Step::Frames(100)).chain([Step::Eof]).collect();
        let (_engine, queue, _counters, _released) = start(steps, 50, Overflow::Block);
        let (seen, error) = drain(&queue);
        assert_eq!(seen.len(), 2000);
        assert_eq!(error, None);
        assert_eq!(queue.counters().1, 0);
    }
}
