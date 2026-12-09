# The narrated demo

A 4 min 43 s walk through the console, narrated in English with captions:
where pyscan sits, how a frame becomes an alarm, then the Lab's shift from
normal to attacked, the inventory, advisories, the response, the
integrations, compliance, and the sensor fleet and audit chain. Everything on
screen is the real console, running lab traffic on one computer.

Re-record it after a change to the UI. Nothing in `out/` is committed: it holds
the console's data, its one-time sign-in link and the videos.

## What is here

| File | What it does |
| --- | --- |
| `boot.sh` | Starts a fresh console on port 8750, two sensors replaying a normal shift to it, and stand-in receivers for the SIEM and a webhook. `bash demo/boot.sh stop` stops all of it. |
| `setup.cjs` | Run by `boot.sh`: adds the SIEM destination and the webhook, and issues the sensors' enrollment tokens, through the console's own displays. |
| `receivers.py` | The stand-ins: a syslog listener and an HTTP endpoint on 127.0.0.1 that accept and drop what they get. |
| `long_shift.py` | Repeats the lab's normal shift for 40 minutes, so the sensors stay busy through a take. |
| `segments.json` | The narration, one segment per scene. |
| `cards.segments.json` | The title and agenda voice-overs. The first segment only warms up the voice and is cut. `PyScan` is spelled that way so the voice says "pie-scan"; the captions show `pyscan`. |
| `blocks.cjs` | The browser's journey, one block per narration segment, time-locked to the voice. |
| `cards/` | The title, agenda and end cards, and the two diagrams shown in the take (`architecture.html`, `pipeline.html`). |
| `captions.py` | Writes `out/publish/captions.srt` from the script's own words. |
| `scripts/` | The recording pipeline (from the aictrl `recording-product-demo` skill), unchanged. |

## Record it again

Needs Node, ffmpeg, the project's `.venv`, and an ElevenLabs API key in
`ELEVENLABS_API_KEY`. The voice is ElevenLabs' premade "Brian", which a free
plan may use through the API; library voices need a paid plan. `npm ci` in
`demo/` installs Playwright.

```bash
# 1. The voice: generated once per script change, then split into scenes
node demo/scripts/tts-oneshot.cjs --segments demo/segments.json --config demo/demo.config.json --out demo/out/voice
node demo/scripts/tts-oneshot.cjs --segments demo/cards.segments.json --config demo/demo.config.json --out demo/out/voice-cards
.venv/Scripts/python demo/scripts/split-narration.py --segments demo/segments.json --out demo/out/voice
.venv/Scripts/python demo/scripts/split-narration.py --segments demo/cards.segments.json --out demo/out/voice-cards
cp demo/out/voice-cards/02-welcome.mp3 demo/out/voice/welcome.mp3
cp demo/out/voice-cards/03-intro.mp3 demo/out/voice/intro.mp3

# 2. The take: a fresh console every time. A "WARN: block overran" line means re-run
bash demo/boot.sh
(cd demo && node scripts/record-demo.cjs --config demo.config.json --blocks blocks.cjs --timeline out/voice/timeline.json --out out)
bash demo/boot.sh stop

# 3. The video, the kit, and captions from the script
node demo/scripts/assemble.cjs --build demo
node demo/scripts/publish.cjs --build demo
.venv/Scripts/python demo/captions.py
```

`assemble.cjs` ends with an error building `out/frames/grid.png` on Windows
(ffmpeg there has no glob patterns); the videos are written before it.

`publish.cjs` writes captions from the transcript, which spells the product
"PiScan", drops words, and starts them 5.5 s late; `captions.py` replaces them.

### The README version

GitHub plays a video of up to 10 MB in a README, with no caption track, so the
README's copy has the captions burned in. This ffmpeg build needs a fontconfig
file naming the Windows fonts folder (`<dir>C:/Windows/Fonts</dir>`):

```bash
cd demo/out/publish
export FONTCONFIG_FILE=/path/to/fonts.conf
VF="scale=1280:-2,subtitles=captions.srt:force_style='FontName=Bahnschrift,FontSize=11,PrimaryColour=&H00EAE7E4,OutlineColour=&H10342F2A,BackColour=&H10342F2A,BorderStyle=3,Outline=3,Shadow=0,MarginV=8'"
ffmpeg -i demo.mp4 -vf "$VF" -c:v libx264 -preset slow -b:v 200k -pass 1 -an -f mp4 NUL
ffmpeg -i demo.mp4 -vf "$VF" -c:v libx264 -preset slow -b:v 200k -pass 2 -c:a aac -b:a 64k -ac 1 -movflags +faststart demo-readme.mp4
```

## Outputs, in `out/publish/`

| File | For |
| --- | --- |
| `demo.mp4` | LinkedIn and anywhere else: 1080p, starts playing before it is fully downloaded. Upload `captions.srt` with it. |
| `demo-720p.mp4` | A lighter copy. |
| `demo-readme.mp4` | The README: 720p, captions burned in, under 10 MB. |
| `captions.srt` | The captions. |
| `poster.jpg` | A still for link previews. |
