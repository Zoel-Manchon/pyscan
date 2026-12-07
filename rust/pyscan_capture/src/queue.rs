//! The bounded hand-over between the capture thread and Python.
//!
//! The capture thread pushes whole dispatch batches under one lock; Python
//! takes up to `max` frames per call, waiting (with the GIL released) at most
//! `timeout` for the first one. The queue is bounded twice: by frame count and
//! by bytes, so a burst of jumbo frames cannot grow memory past `max_bytes`.
//!
//! What happens when it is full depends on the source. A live capture must
//! never stall the kernel ring, so it drops the newest frames and counts them.
//! A file has no deadline, so its reader waits for room instead and loses
//! nothing.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// One captured frame: seconds since the epoch, and the bytes as captured.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub ts: f64,
    pub data: Vec<u8>,
}

/// What a full queue does with the next frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overflow {
    /// Live capture: drop it and count it.
    Drop,
    /// Offline: wait until the consumer makes room (or closes the queue).
    Block,
}

/// The result of asking for a batch.
#[derive(Debug, PartialEq)]
pub enum Pop {
    /// At least one frame, at most the number asked for.
    Frames(Vec<Frame>),
    /// Nothing arrived within the timeout; the capture is still running.
    Timeout,
    /// The capture is over and the queue is empty. Carries the error that
    /// ended it, once; later calls see `Ended(None)`.
    Ended(Option<String>),
}

/// The smallest byte bound accepted: one maximum-size frame always fits.
pub const MIN_BYTES: usize = 65_536;

#[derive(Debug, Default)]
struct State {
    frames: VecDeque<Frame>,
    bytes: usize,
    /// The producer is done (end of file, or an error).
    finished: bool,
    error: Option<String>,
    /// The consumer closed the queue: the producer should stop.
    closed: bool,
    dropped: u64,
    delivered: u64,
}

#[derive(Debug)]
pub struct FrameQueue {
    state: Mutex<State>,
    not_empty: Condvar,
    not_full: Condvar,
    max_frames: usize,
    max_bytes: usize,
}

impl FrameQueue {
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        FrameQueue {
            state: Mutex::new(State::default()),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            max_frames: max_frames.max(1),
            max_bytes: max_bytes.max(MIN_BYTES),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding this lock cannot leave the state torn (every
        // update is a few field writes), so a poisoned lock is still usable.
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn fits(&self, state: &State, frame: &Frame) -> bool {
        // An empty queue takes any frame, so one oversized frame cannot wedge
        // a blocking producer for ever.
        state.frames.is_empty()
            || (state.frames.len() < self.max_frames && state.bytes + frame.data.len() <= self.max_bytes)
    }

    /// Move every frame of `batch` into the queue (draining it), returning how
    /// many did not make it in. With `Overflow::Drop` a full queue drops the
    /// frame and counts it; with `Overflow::Block` the producer waits for room.
    /// Once the consumer has closed the queue the rest is discarded, and not
    /// counted as dropped: nobody is listening any more.
    pub fn push_all(&self, batch: &mut Vec<Frame>, overflow: Overflow) -> u64 {
        if batch.is_empty() {
            return 0;
        }
        let mut state = self.lock();
        let mut overflowed = 0u64;
        let mut discarded = 0u64;
        let mut pushed = false;
        for frame in batch.drain(..) {
            if overflow == Overflow::Block {
                while !state.closed && !self.fits(&state, &frame) {
                    if pushed {
                        // Wake the consumer before sleeping, or both would wait.
                        self.not_empty.notify_all();
                        pushed = false;
                    }
                    state = self.not_full.wait(state).unwrap_or_else(|p| p.into_inner());
                }
            }
            if state.closed {
                discarded += 1;
                continue;
            }
            if !self.fits(&state, &frame) {
                overflowed += 1;
                continue;
            }
            state.bytes += frame.data.len();
            state.frames.push_back(frame);
            pushed = true;
        }
        state.dropped += overflowed;
        drop(state);
        if pushed {
            self.not_empty.notify_all();
        }
        overflowed + discarded
    }

    /// Take up to `max` frames, waiting at most `timeout` for the first.
    pub fn pop_batch(&self, max: usize, timeout: Duration) -> Pop {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = self.lock();
        loop {
            if !state.frames.is_empty() {
                let take = max.max(1).min(state.frames.len());
                let batch: Vec<Frame> = state.frames.drain(..take).collect();
                state.bytes -= batch.iter().map(|f| f.data.len()).sum::<usize>();
                state.delivered += batch.len() as u64;
                drop(state);
                self.not_full.notify_all();
                return Pop::Frames(batch);
            }
            if state.finished || state.closed {
                return Pop::Ended(state.error.take());
            }
            let now = Instant::now();
            let remaining = match deadline {
                Some(deadline) if deadline > now => deadline - now,
                Some(_) => return Pop::Timeout,
                None => Duration::from_secs(3600), // an absurd timeout: wait in long slices
            };
            state = self.not_empty.wait_timeout(state, remaining).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    /// Producer side: no more frames will come. `error` says why, if it failed.
    pub fn finish(&self, error: Option<String>) {
        let mut state = self.lock();
        state.finished = true;
        if state.error.is_none() {
            state.error = error;
        }
        drop(state);
        self.not_empty.notify_all();
    }

    /// Consumer side: stop. Wakes a producer waiting for room and a consumer
    /// waiting for frames; whatever is still queued is released.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.frames.clear();
        state.bytes = 0;
        drop(state);
        self.not_full.notify_all();
        self.not_empty.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// (frames queued now, frames dropped because the queue was full, frames delivered)
    pub fn counters(&self) -> (usize, u64, u64) {
        let state = self.lock();
        (state.frames.len(), state.dropped, state.delivered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn frame(ts: f64, len: usize) -> Frame {
        Frame { ts, data: vec![0u8; len] }
    }

    fn frames(n: usize) -> Vec<Frame> {
        (0..n).map(|i| frame(i as f64, 10)).collect()
    }

    #[test]
    fn a_batch_is_capped_at_the_size_asked_for() {
        let q = FrameQueue::new(100, MIN_BYTES);
        q.push_all(&mut frames(10), Overflow::Drop);
        match q.pop_batch(4, Duration::ZERO) {
            Pop::Frames(got) => assert_eq!(got.iter().map(|f| f.ts).collect::<Vec<_>>(), vec![0.0, 1.0, 2.0, 3.0]),
            other => panic!("expected frames, got {other:?}"),
        }
        match q.pop_batch(100, Duration::ZERO) {
            Pop::Frames(got) => assert_eq!(got.len(), 6),
            other => panic!("expected frames, got {other:?}"),
        }
        assert_eq!(q.counters(), (0, 0, 10));
    }

    #[test]
    fn an_empty_queue_times_out_rather_than_blocking() {
        let q = FrameQueue::new(10, MIN_BYTES);
        let started = Instant::now();
        assert_eq!(q.pop_batch(10, Duration::from_millis(30)), Pop::Timeout);
        assert!(started.elapsed() >= Duration::from_millis(25));
    }

    #[test]
    fn a_full_live_queue_drops_the_newest_and_counts_them() {
        let q = FrameQueue::new(3, MIN_BYTES);
        let mut batch = frames(10);
        assert_eq!(q.push_all(&mut batch, Overflow::Drop), 7);
        assert!(batch.is_empty());
        let (queued, dropped, _) = q.counters();
        assert_eq!((queued, dropped), (3, 7));
        match q.pop_batch(10, Duration::ZERO) {
            Pop::Frames(got) => assert_eq!(got.iter().map(|f| f.ts).collect::<Vec<_>>(), vec![0.0, 1.0, 2.0]),
            other => panic!("expected frames, got {other:?}"),
        }
    }

    #[test]
    fn the_byte_bound_holds_even_when_the_frame_bound_does_not() {
        let q = FrameQueue::new(1000, MIN_BYTES);
        let mut batch: Vec<Frame> = (0..5).map(|i| frame(i as f64, 30_000)).collect();
        assert_eq!(q.push_all(&mut batch, Overflow::Drop), 3); // 2 x 30 000 fit in 64 KiB
        assert_eq!(q.counters().0, 2);
    }

    #[test]
    fn an_oversized_frame_still_fits_an_empty_queue() {
        let q = FrameQueue::new(10, MIN_BYTES);
        assert_eq!(q.push_all(&mut vec![frame(0.0, MIN_BYTES * 2)], Overflow::Block), 0);
        assert_eq!(q.counters().0, 1);
    }

    #[test]
    fn a_blocking_producer_waits_for_room_and_loses_nothing() {
        let q = Arc::new(FrameQueue::new(4, MIN_BYTES));
        let producer = {
            let q = Arc::clone(&q);
            thread::spawn(move || q.push_all(&mut frames(50), Overflow::Block))
        };
        let mut seen = Vec::new();
        while seen.len() < 50 {
            if let Pop::Frames(got) = q.pop_batch(3, Duration::from_secs(5)) {
                assert!(got.len() <= 3);
                seen.extend(got.into_iter().map(|f| f.ts));
            }
        }
        assert_eq!(producer.join().unwrap(), 0);
        assert_eq!(seen, (0..50).map(|i| i as f64).collect::<Vec<_>>());
        assert_eq!(q.counters().1, 0);
    }

    #[test]
    fn closing_wakes_a_blocked_producer() {
        let q = Arc::new(FrameQueue::new(2, MIN_BYTES));
        let producer = {
            let q = Arc::clone(&q);
            thread::spawn(move || q.push_all(&mut frames(10), Overflow::Block))
        };
        thread::sleep(Duration::from_millis(50));
        q.close();
        let discarded = producer.join().unwrap();
        assert_eq!(discarded, 8);
        assert_eq!(q.counters().1, 0, "frames discarded after close are not counted as drops");
        assert_eq!(q.pop_batch(10, Duration::ZERO), Pop::Ended(None));
    }

    #[test]
    fn closing_wakes_a_waiting_consumer() {
        let q = Arc::new(FrameQueue::new(2, MIN_BYTES));
        let consumer = {
            let q = Arc::clone(&q);
            thread::spawn(move || q.pop_batch(10, Duration::from_secs(30)))
        };
        thread::sleep(Duration::from_millis(50));
        q.close();
        assert_eq!(consumer.join().unwrap(), Pop::Ended(None));
    }

    #[test]
    fn the_end_comes_after_the_last_frame_and_the_error_is_told_once() {
        let q = FrameQueue::new(10, MIN_BYTES);
        q.push_all(&mut frames(2), Overflow::Drop);
        q.finish(Some("interface went down".into()));
        assert!(matches!(q.pop_batch(10, Duration::ZERO), Pop::Frames(f) if f.len() == 2));
        assert_eq!(q.pop_batch(10, Duration::ZERO), Pop::Ended(Some("interface went down".into())));
        assert_eq!(q.pop_batch(10, Duration::ZERO), Pop::Ended(None));
    }

    #[test]
    fn a_frame_pushed_from_another_thread_wakes_the_consumer_early() {
        let q = Arc::new(FrameQueue::new(10, MIN_BYTES));
        let producer = {
            let q = Arc::clone(&q);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                q.push_all(&mut frames(1), Overflow::Drop);
            })
        };
        let started = Instant::now();
        assert!(matches!(q.pop_batch(10, Duration::from_secs(10)), Pop::Frames(_)));
        assert!(started.elapsed() < Duration::from_secs(5));
        producer.join().unwrap();
    }
}
