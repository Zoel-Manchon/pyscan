"""Write the demo's captions from the script, timed by the speech-to-text words.

publish.cjs builds captions.srt from the transcript itself, which spells the
product "PiScan", drops words from the protocol list and starts the narration
5.5 s late (it counts the end card as lead-in); it also leaves the title and
agenda voice-overs uncaptioned. This writes the script's own words instead,
each timed by the transcript word it aligns with, across all three voiced
parts of final.mp4, at the offsets assemble.cjs uses.

    python demo/captions.py            # rewrites demo/out/publish/captions.srt
"""

from __future__ import annotations

import difflib
import json
import re
import subprocess
from pathlib import Path

DEMO = Path(__file__).resolve().parent
OUT = DEMO / "out"
LINE = 42          # characters a caption line may hold
MAX_CUE = 4.0      # seconds a caption may stay up
PAD = 1.7          # assemble.cjs: a card lasts its voice-over plus this
CARD_DELAY = 0.8   # assemble.cjs: a card's voice starts this late
MAIN_DELAY = 0.2   # assemble.cjs: the narration starts this late in main.mp4
SPELLING = {"PyScan": "pyscan"}  # spelled for the voice, shown as the product is


def duration(path: Path) -> float:
    out = subprocess.run(  # noqa: S603 (fixed ffprobe call on our own files)
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
        capture_output=True, text=True, check=True,
    )
    return float(out.stdout.strip())


def key(word: str) -> str:
    return re.sub(r"[^a-z0-9]", "", word.lower())


def timed(script: list[str], stt: list[dict]) -> list[tuple[str, float, float]]:
    """Each script word with the start and end of the transcript word it matches."""
    heard = [w for w in stt if w.get("type", "word") == "word"]
    times: list[tuple[float, float] | None] = [None] * len(script)
    matcher = difflib.SequenceMatcher(None, [key(w) for w in script], [key(w["text"]) for w in heard], autojunk=False)
    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == "equal":
            for k in range(i2 - i1):
                w = heard[j1 + k]
                times[i1 + k] = (w["start"], w["end"])
        elif op == "replace":
            # Heard differently (PiScan, "IEC 104"): spread over what was heard there.
            lo, hi = heard[j1]["start"], heard[j2 - 1]["end"]
            share = (hi - lo) / (i2 - i1)
            for k in range(i2 - i1):
                times[i1 + k] = (lo + share * k, lo + share * (k + 1))
    # Words the transcript did not hear at all: spread them between their neighbours.
    known = [i for i, t in enumerate(times) if t]
    for i, t in enumerate(times):
        if t:
            continue
        before = max((k for k in known if k < i), default=None)
        after = min((k for k in known if k > i), default=None)
        lo = times[before][1] if before is not None else (times[after][0] if after is not None else 0.0)
        hi = times[after][0] if after is not None else lo + 0.4
        a = before if before is not None else i - 1
        b = after if after is not None else i + 1
        share = (hi - lo) / (b - a)
        times[i] = (lo + share * (i - a - 1), lo + share * (i - a))
    return [(w, s, e) for w, (s, e) in zip(script, times, strict=True)]


def cues(words: list[tuple[str, float, float]], shift: float) -> list[tuple[float, float, str]]:
    out: list[tuple[float, float, str]] = []
    group: list[tuple[str, float, float]] = []

    def flush() -> None:
        if group:
            out.append((group[0][1] + shift, group[-1][2] + shift, " ".join(w for w, _, _ in group)))
            group.clear()

    for word in words:
        text = " ".join(w for w, _, _ in group)
        if group and (len(text) + 1 + len(word[0]) > LINE or word[2] - group[0][1] > MAX_CUE):
            flush()
        group.append(word)
        if word[0][-1] in ".?!:":
            flush()
    flush()
    return out


def words_of(text: str) -> list[str]:
    for spelled, shown in SPELLING.items():
        text = text.replace(spelled, shown)
    return text.split()


def part(folder: Path, segments: Path, slugs: set[str] | None) -> dict[str, list[tuple[str, float, float]]]:
    """The timed script words of each wanted segment, in the full track's time."""
    stt = json.loads((folder / "narration-full.stt.json").read_text(encoding="utf-8"))["words"]
    segs = json.loads(segments.read_text(encoding="utf-8"))
    script = [(s["slug"], w) for s in segs for w in words_of(s["text"])]
    every = timed([w for _, w in script], stt)
    found: dict[str, list[tuple[str, float, float]]] = {}
    for (slug, _), word in zip(script, every, strict=True):
        if slugs is None or slug in slugs:
            found.setdefault(slug, []).append(word)
    return found


def ts(t: float) -> str:
    ms = round(max(t, 0) * 1000)
    return f"{ms // 3600000:02}:{ms // 60000 % 60:02}:{ms // 1000 % 60:02},{ms % 1000:03}"


def main() -> None:
    voice = OUT / "voice"
    title = duration(voice / "welcome.mp3") + PAD
    agenda = duration(voice / "intro.mp3") + PAD
    cards = part(OUT / "voice-cards", DEMO / "cards.segments.json", {"welcome", "intro"})
    card_timeline = json.loads((OUT / "voice-cards" / "timeline.json").read_text(encoding="utf-8"))
    timeline = {s["slug"]: s["start"] for s in card_timeline}

    every: list[tuple[float, float, str]] = []
    every += cues(cards["welcome"], CARD_DELAY - timeline["welcome"])
    every += cues(cards["intro"], title + CARD_DELAY - timeline["intro"])
    for words in part(voice, DEMO / "segments.json", None).values():
        every += cues(words, title + agenda + MAIN_DELAY)

    # A caption leaves when the next one comes, never after.
    fixed = [(s, min(e, every[i + 1][0] - 0.04) if i + 1 < len(every) else e, t) for i, (s, e, t) in enumerate(every)]
    srt = "\n".join(f"{i}\n{ts(s)} --> {ts(e)}\n{t}\n" for i, (s, e, t) in enumerate(fixed, 1))
    target = OUT / "publish" / "captions.srt"
    target.write_text(srt, encoding="utf-8")
    print(f"{target}: {len(fixed)} captions, narration from {title + agenda + MAIN_DELAY:.1f} s")


if __name__ == "__main__":
    main()
