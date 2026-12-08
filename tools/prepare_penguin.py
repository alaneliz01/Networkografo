"""Prepare the GUI mascot reactions: any image (GIF, WebP, JPG, PNG) -> assets/penguin/<reaction>.gif

Resizes, replaces the plain background with the GUI's dark color and saves the
frame timings, so the GUI only needs tkinter at run time.

    python tools/prepare_penguin.py idle=Tux-walk.webp scanning=tux-grep.gif ...

Needs Pillow (pip install pillow), only for this script.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageSequence

REACTIONS = ("idle", "scanning", "working", "happy", "alert")
OUT = Path(__file__).resolve().parent.parent / "assets" / "penguin"
HEIGHT = 170
BACKGROUND = (5, 10, 7)  # the GUI background, #050a07


def convert(source: Path, target: Path) -> list[int]:
    image = Image.open(source)
    frames, durations = [], []
    for frame in ImageSequence.Iterator(image):
        rgba = frame.convert("RGBA")
        flat = Image.new("RGB", rgba.size, (255, 255, 255))
        flat.paste(rgba, mask=rgba.getchannel("A"))
        width = round(flat.width * HEIGHT / flat.height)
        flat = flat.resize((width, HEIGHT), Image.LANCZOS)
        for corner in ((0, 0), (width - 1, 0), (0, HEIGHT - 1), (width - 1, HEIGHT - 1)):
            ImageDraw.floodfill(flat, corner, BACKGROUND, thresh=60)
        frames.append(flat.convert("P", palette=Image.ADAPTIVE, colors=255))
        durations.append(int(frame.info.get("duration", image.info.get("duration", 100)) or 100))
    frames[0].save(target, save_all=True, append_images=frames[1:], duration=durations, loop=0, disposal=2)
    return durations


def main(pairs: list[str]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    timing_file = OUT / "timing.json"
    timing = json.loads(timing_file.read_text()) if timing_file.is_file() else {}
    for pair in pairs:
        reaction, _, source = pair.partition("=")
        if reaction not in REACTIONS or not source:
            sys.exit(f"Use reaction=image with a reaction in {', '.join(REACTIONS)}")
        timing[reaction] = convert(Path(source), OUT / f"{reaction}.gif")
        print(f"{reaction}: {source} -> {OUT / (reaction + '.gif')} ({len(timing[reaction])} frames)")
    timing_file.write_text(json.dumps(timing, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
