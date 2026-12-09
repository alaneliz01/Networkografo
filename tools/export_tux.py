"""Export Tux (networkgrafo/ui/tux_sprite.py) as images for the docs.

    python tools/export_tux.py

Writes:
  docs/tux.svg            Tux standing, crisp at any size (README, banner).
  docs/tux-reactions.gif  Every GUI reaction side by side, animated.

Needs Pillow only for the GIF (pip install -e ".[dev]").
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from networkgrafo.ui import tux_sprite  # noqa: E402

REACTIONS = tuple(tux_sprite.ANIMATIONS)
BACKGROUND = "#07110b"
SCALE, STEP_MS, LENGTH_MS = 4, 60, 3600


def rgb(color: str) -> tuple[int, int, int]:
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


def frame_at(frames: list[tuple[list[str], int]], ms: int) -> list[str]:
    total = sum(delay for _, delay in frames)
    ms %= total
    for rows, delay in frames:
        if ms < delay:
            return rows
        ms -= delay
    return frames[-1][0]


def main() -> None:
    docs = ROOT / "docs"
    (docs / "tux.svg").write_text(tux_sprite.to_svg(tux_sprite.draw(tux_sprite.BASE)), encoding="utf-8")
    print(f"wrote {docs / 'tux.svg'}")

    from PIL import Image
    animations = {name: tux_sprite.frames(name) for name in REACTIONS}
    images = []
    for ms in range(0, LENGTH_MS, STEP_MS):
        image = Image.new("RGB", (len(REACTIONS) * (tux_sprite.WIDTH + 3) + 3, tux_sprite.HEIGHT + 6), BACKGROUND)
        for column, name in enumerate(REACTIONS):
            rows = frame_at(animations[name], ms)
            left = 3 + column * (tux_sprite.WIDTH + 3)
            for y, row in enumerate(rows):
                for x, letter in enumerate(row):
                    if letter != ".":
                        image.putpixel((left + x, 3 + y), rgb(tux_sprite.PALETTE[letter]))
        images.append(image.resize((image.width * SCALE, image.height * SCALE), Image.NEAREST))
    images[0].save(docs / "tux-reactions.gif", save_all=True, append_images=images[1:], duration=STEP_MS, loop=0,
                   optimize=True)
    print(f"wrote {docs / 'tux-reactions.gif'} ({len(images)} frames, {images[0].width}x{images[0].height})")


if __name__ == "__main__":
    main()
