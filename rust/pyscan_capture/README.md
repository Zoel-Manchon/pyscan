# pyscan-capture

The optional high-throughput capture core for [pyscan](https://github.com/Zoel-Manchon/pyscan).
It captures with libpcap on a Rust thread and hands frames to Python in batches.

pyscan itself stays pure Python. When this package is installed and libpcap is
present, `pyscan sniff --live` and `pyscan monitor --live` use it automatically.
Without it they run exactly as before. To choose a back end yourself, pass
`--backend rust|af_packet|scapy`.

## What it does

- **Captures through libpcap on all three systems.** Npcap on Windows, the
  system libpcap on macOS and Linux. The library is **loaded at run time**, so
  the wheel builds without the Npcap SDK or libpcap headers. To use a specific
  build, such as PF_RING's libpcap, set `PYSCAN_LIBPCAP=/path/to/libpcap.so`.
- **Filters in the kernel.** A BPF filter is applied before any packet is
  copied. pyscan defaults it to the OT ports (Modbus 502, IEC-104 2404,
  S7comm 102), VLAN-tagged or not.
- **Releases the GIL.** A dedicated thread reads one libpcap dispatch at a time
  into a bounded queue (65,536 frames and 64 MiB by default). Python waits for
  frames with the GIL released.
- **Drops when full, and says so.** A live queue that fills up drops the newest
  frames and counts them. Nothing in it grows without bound.
- **Batches.** `next_batch(max_frames, timeout)` returns many frames per call,
  which keeps per-packet Python overhead low.
- **Reads files too.** `Capture.open_offline(path)` reads a pcap or pcapng
  file. It never drops: the reader waits for the consumer. That makes the
  benchmark repeatable without live traffic.

```python
import pyscan_capture

with pyscan_capture.Capture.open_live("Ethernet", ["tcp port 502"]) as cap:
    while (batch := cap.next_batch(512, 0.3)) is not None:
        for ts, linktype, frame in batch:  # an empty batch is a heartbeat
            ...
        print(cap.stats())  # received, kernel_dropped, queue_dropped, ...
```

## Build

You need a stable Rust toolchain and maturin (pip installs maturin itself when it builds).

```bash
pip install ./rust/pyscan_capture             # build and install the wheel
maturin build --release -m rust/pyscan_capture/Cargo.toml   # or just build it
cargo test --manifest-path rust/pyscan_capture/Cargo.toml   # Rust tests, no Python needed
```

One abi3 wheel per platform serves CPython 3.11 and every later version.
