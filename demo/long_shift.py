"""Write a long normal shift for the demo's sensors: the lab's normal shift, repeated.

The lab's normal capture spans under a minute. Replayed at capture speed, a
sensor would finish it, stop, and show as not reporting halfway through a take.
Repeated with its timestamps shifted, it keeps both sensors busy for as long as
any take lasts.

    python demo/long_shift.py IN.pcap OUT.pcap [MINUTES]
"""

from __future__ import annotations

import sys

from pyscan.adapters.capture.pcap_reader import open_capture
from pyscan.adapters.capture.pcap_writer import PcapWriter


def main(source: str, target: str, minutes: float = 40.0) -> None:
    frames = [(ts, raw) for ts, _linktype, raw in open_capture(source)]
    first, last = frames[0][0], frames[-1][0]
    period = last - first + 1.0
    rounds = int(minutes * 60 // period) + 1
    with PcapWriter(target) as out:
        for n in range(rounds):
            for ts, raw in frames:
                out.write(ts + n * period, raw)
    print(f"{target}: {rounds} rounds of {len(frames)} frames, {rounds * period / 60:.0f} minutes")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 40.0)
