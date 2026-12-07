"""Frames per second: the pure-Python capture path against the Rust core.

    python tools/bench_capture.py                 # 1,000,000 frames, best of 3
    python tools/bench_capture.py --frames 200000 --repeat 1

No live traffic is needed. The script writes two large captures to a
temporary folder, and both paths read the same bytes from disk:

  * ot.pcap:    the `pyscan lab` attack, repeated. Every frame is OT traffic.
  * mixed.pcap: the same OT frames with `--noise` HTTPS frames after each one.
    This looks like a plant SPAN port, where most traffic is not OT.

Each path is timed reading only ("capture"), and reading plus
`pyscan.domain.packet.decode` ("capture + decode"), which is the work
`pyscan monitor` does before the rules run. The Rust path is timed both
unfiltered and with the default OT filter. With the filter, libpcap discards
non-OT frames before Python sees them, so its figure is wire frames per
second: every frame in the file, divided by the time taken.

scapy is timed too when it is installed. It is the live back end on Windows
and macOS without the extension. pyscan does not load scapy's protocol
layers, so scapy hands it Raw packets, and that is what is timed here: one
Python packet object per frame, built by scapy's own pcap reader. It is timed
on a slice of the file, because it is slow.

Live capture has costs no file has: the driver, the kernel ring, copying to
user space. libpcap pays those in C on the Rust path, off the GIL. These
figures measure the part that runs in Python's process: the cost per frame of
getting it to the decoder.
"""

from __future__ import annotations

import argparse
import logging
import platform
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from pyscan.adapters.capture import fast_capture
from pyscan.adapters.capture.pcap_reader import read_pcap
from pyscan.adapters.capture.pcap_writer import write_pcap
from pyscan.domain.ot_traffic import Exchange, build_frames, encode_frame
from pyscan.domain.packet import decode

Frames = Iterable[tuple[float, int, bytes] | None]


def make_captures(folder: Path, total: int, noise: int) -> tuple[Path, Path]:
    """Write ot.pcap (all OT) and mixed.pcap (1 OT frame in noise+1), each `total` frames."""
    scenario = build_frames()
    span = scenario[-1][0] - scenario[0][0] + 1.0

    def ot_frames() -> Iterator[tuple[float, bytes]]:
        round_ = 0
        while True:
            for ts, frame in scenario:
                yield ts + round_ * span, frame
            round_ += 1

    def take(frames: Iterator[tuple[float, bytes]], n: int) -> Iterator[tuple[float, bytes]]:
        for _ in range(n):
            yield next(frames)

    web = encode_frame(Exchange(0.0, "10.10.30.50", "93.184.216.34", 51000, 443, b"\x17\x03\x03" + bytes(97)))

    def mixed() -> Iterator[tuple[float, bytes]]:
        for ts, frame in ot_frames():
            yield ts, frame
            for k in range(noise):
                yield ts + (k + 1) * 1e-6, web

    ot_path, mixed_path = folder / "ot.pcap", folder / "mixed.pcap"
    write_pcap(ot_path, take(ot_frames(), total))
    write_pcap(mixed_path, take(mixed(), total))
    return ot_path, mixed_path


def count(frames: Frames) -> int:
    n = 0
    for item in frames:
        if item is not None:
            n += 1
    return n


def count_decoded(frames: Frames) -> int:
    n = 0
    for item in frames:
        if item is not None:
            ts, linktype, raw = item
            decode(raw, linktype, ts)
            n += 1
    return n


def scapy_frames(path: Path, limit: int) -> Iterator[tuple[float, int, bytes]]:
    """What the scapy live back end does per packet: build a packet, take its bytes."""
    from scapy.utils import PcapReader  # type: ignore[import-not-found,unused-ignore]

    with PcapReader(str(path)) as reader:
        for i, pkt in enumerate(reader):
            if i >= limit:
                return
            yield float(pkt.time), 1, getattr(pkt, "original", None) or bytes(pkt)


def best(repeat: int, run: Callable[[], int]) -> tuple[float, int]:
    """The fastest of `repeat` runs: (seconds, frames handled)."""
    results = []
    for _ in range(repeat):
        started = time.perf_counter()
        handled = run()
        results.append((time.perf_counter() - started, handled))
    return min(results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--frames", type=int, default=1_000_000, help="frames per capture file")
    parser.add_argument("--noise", type=int, default=9, help="non-OT frames after each OT frame in mixed.pcap")
    parser.add_argument("--repeat", type=int, default=3, help="runs per measurement; the best is kept")
    parser.add_argument("--scapy-frames", type=int, default=50_000, help="frames scapy is timed on")
    args = parser.parse_args()

    module = fast_capture.load()
    if module is None:
        print("pyscan-capture is not installed (or libpcap is missing): pip install ./rust/pyscan_capture")
        return 1
    try:  # imported now, so scapy's start-up is not timed as reading
        from scapy.utils import PcapReader  # noqa: F401  # type: ignore[import-not-found,unused-ignore]

        have_scapy = True
    except ImportError:
        have_scapy = False
    # As live_capture does: scapy's "unknown link type, using Raw" warnings are noise.
    for name in ("scapy.runtime", "scapy.loading"):
        logging.getLogger(name).setLevel(logging.ERROR)

    with tempfile.TemporaryDirectory(prefix="pyscan-bench-") as tmp:
        print(f"Writing two captures of {args.frames:,} frames ...", file=sys.stderr)
        ot_path, mixed_path = make_captures(Path(tmp), args.frames, args.noise)
        size_mb = ot_path.stat().st_size / 1e6, mixed_path.stat().st_size / 1e6

        rows: list[tuple[str, str, str, float, int]] = []

        def measure(file: str, path: Path, path_name: str, work: str, run: Callable[[], int], wire: int) -> None:
            print(f"  {file:<6} {path_name:<28} {work} ...", file=sys.stderr)
            seconds, _handled = best(args.repeat, run)
            rows.append((file, path_name, work, wire / seconds, _handled))

        for file, path in (("ot", ot_path), ("mixed", mixed_path)):
            total = args.frames
            measure(file, path, "pure Python (read_pcap)", "capture", lambda p=path: count(read_pcap(p)), total)
            measure(file, path, "Rust core, no filter", "capture", lambda p=path: count(fast_capture.open_offline(p, bpf="")), total)
            measure(file, path, "pure Python (read_pcap)", "capture + decode", lambda p=path: count_decoded(read_pcap(p)), total)
            measure(
                file, path, "Rust core, no filter", "capture + decode",
                lambda p=path: count_decoded(fast_capture.open_offline(p, bpf="")), total,
            )
            measure(
                file, path, "Rust core, OT filter", "capture + decode",
                lambda p=path: count_decoded(fast_capture.open_offline(p, bpf=None)), total,
            )
            if have_scapy:
                limit = min(args.scapy_frames, total)
                measure(
                    file, path, f"scapy ({limit:,} frames)", "capture + decode",
                    lambda p=path, n=limit: count_decoded(scapy_frames(p, n)), limit,
                )

    print()
    print(f"{platform.processor() or platform.machine()} · {platform.system()} {platform.release()} · "
          f"Python {platform.python_version()} · {module.library_version()}")
    print(f"{args.frames:,} frames per file (ot.pcap {size_mb[0]:.0f} MB, mixed.pcap {size_mb[1]:.0f} MB, "
          f"1 OT frame in {args.noise + 1}); best of {args.repeat}")
    print()
    print("| File | Path | Work | Wire frames/s | Frames reaching Python |")
    print("| --- | --- | --- | ---: | ---: |")
    for file, path_name, work, rate, handled in rows:
        print(f"| {file} | {path_name} | {work} | {rate:,.0f} | {handled:,} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
