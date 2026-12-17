"""Record the demo: run it for real, capture its output, render a GIF.

    python demo/record.py

Runs ``demo/attack_demo.py`` as a subprocess, timestamps every line it prints
and writes two artefacts:

  docs/demo.cast   asciicast v2, playable with ``asciinema play``
  docs/demo.gif    the same recording rendered frame by frame with Pillow

Nothing is typed or edited by hand: the GIF shows exactly what the run
printed, in the order and with the pacing it was printed. Requires the
``demo`` extra (``pip install -e ".[demo]"``).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
COLS, ROWS = 112, 30
FONT_SIZE = 15
BACKGROUND = (13, 17, 23)
DEFAULT = (201, 209, 217)
COLOURS = {
    "31": (248, 81, 73),
    "32": (63, 185, 80),
    "33": (210, 153, 34),
    "36": (57, 197, 207),
    "90": (110, 118, 129),
}
MAX_FRAME_SECONDS = 3.0
SGR = re.compile(r"\x1b\[([0-9;]*)m")
FONT_CANDIDATES = (
    ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    ),
    ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc"),
)


def capture() -> list[tuple[float, str]]:
    """Run the demo and return ``(seconds since start, line)`` for each line."""
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen(
        [sys.executable, str(ROOT / "demo" / "attack_demo.py")],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=ROOT,
    )
    assert process.stdout is not None
    started = time.perf_counter()
    events = [(time.perf_counter() - started, line.rstrip("\n")) for line in process.stdout]
    if process.wait() != 0:
        raise SystemExit("the demo failed; not recording a broken run")
    return events


def write_cast(events: list[tuple[float, str]], path: Path) -> None:
    header = {
        "version": 2,
        "width": COLS,
        "height": ROWS,
        "timestamp": int(time.time()),
        "title": "MCP Security Gateway demo",
        "env": {"TERM": "xterm-256color"},
    }
    lines = [json.dumps(header)]
    lines += [json.dumps([round(at, 3), "o", text + "\r\n"]) for at, text in events]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _fonts() -> tuple[ImageFont.FreeTypeFont, ImageFont.FreeTypeFont]:
    for regular, bold in FONT_CANDIDATES:
        if Path(regular).exists():
            return (
                ImageFont.truetype(regular, FONT_SIZE),
                ImageFont.truetype(bold if Path(bold).exists() else regular, FONT_SIZE),
            )
    raise SystemExit("no monospace font found; install DejaVu Sans Mono or edit FONT_CANDIDATES")


def _segments(line: str) -> list[tuple[str, tuple[int, int, int], bool]]:
    """Split a line with SGR escapes into ``(text, colour, bold)`` runs."""
    runs: list[tuple[str, tuple[int, int, int], bool]] = []
    colour, bold, position = DEFAULT, False, 0
    for match in SGR.finditer(line):
        if match.start() > position:
            runs.append((line[position : match.start()], colour, bold))
        for code in match.group(1).split(";") or ["0"]:
            if code in ("", "0"):
                colour, bold = DEFAULT, False
            elif code == "1":
                bold = True
            elif code in COLOURS:
                colour = COLOURS[code]
        position = match.end()
    if position < len(line):
        runs.append((line[position:], colour, bold))
    return runs


def render_gif(events: list[tuple[float, str]], path: Path) -> None:
    regular, bold = _fonts()
    cell_width = regular.getlength("M")
    line_height = FONT_SIZE + 4
    margin = 14
    size = (int(cell_width * COLS) + 2 * margin, line_height * ROWS + 2 * margin)
    frames: list[Image.Image] = []
    durations: list[int] = []
    screen: list[str] = []
    for index, (at, line) in enumerate(events):
        screen.append(line)
        visible = screen[-ROWS:]
        image = Image.new("RGB", size, BACKGROUND)
        draw = ImageDraw.Draw(image)
        for row, text in enumerate(visible):
            x = float(margin)
            for run, colour, is_bold in _segments(text):
                draw.text(
                    (x, margin + row * line_height),
                    run,
                    font=bold if is_bold else regular,
                    fill=colour,
                )
                x += cell_width * len(run)
        until = events[index + 1][0] if index + 1 < len(events) else at + MAX_FRAME_SECONDS
        frames.append(image.quantize(colors=32, method=Image.Quantize.MEDIANCUT))
        durations.append(int(1000 * min(MAX_FRAME_SECONDS, max(0.04, until - at))))
    durations[-1] = 6000
    frames[0].save(
        path, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True
    )


def main() -> int:
    events = capture()
    docs = ROOT / "docs"
    write_cast(events, docs / "demo.cast")
    render_gif(events, docs / "demo.gif")
    total = events[-1][0]
    size = (docs / "demo.gif").stat().st_size / 1024
    print(
        f"recorded {len(events)} lines over {total:.0f}s "
        f"-> docs/demo.cast, docs/demo.gif ({size:.0f} KiB)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
