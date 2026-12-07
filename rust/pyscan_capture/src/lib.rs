//! pyscan's capture core: libpcap on a Rust thread, batched into Python.
//!
//! The layers, from the bottom:
//!
//! * `queue`  — the bounded hand-over (frames and bytes), drop-or-wait when full.
//! * `engine` — the capture thread, generic over a `Source`, with counters.
//! * `device` — which device a name means, and the default one.
//! * `error`  — failures sorted by what the user can do about them.
//! * `pcap`   — libpcap itself, loaded at run time; a `Source`.
//! * `python` — the extension module (only with the `python` feature).
//!
//! Everything but `pcap` and `python` is plain Rust and is tested by
//! `cargo test` with no libpcap and no Python on the machine.

pub mod device;
pub mod engine;
pub mod error;
pub mod pcap;
pub mod queue;

#[cfg(feature = "python")]
mod python;
