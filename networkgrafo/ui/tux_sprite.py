"""Tux, the Networkgrafo penguin: original pixel art drawn by code.

No image files: every frame is built from simple shapes (ellipses, rectangles, lines) on a
small pixel grid, outlined automatically, then scaled up. That keeps Tux in the repository,
free of anyone else's artwork, and lets the GUI, the docs (SVG) and tests share one drawing.

His outfit: a black hoodie (hood up, neon green drawstrings) and his laptop.
Reactions (the GUI picks one):
  idle      laptop under his arm, blinking
  scanning  magnifier over the laptop screen
  working   typing on the laptop
  drinking  the AI is thinking: he chugs water (AI is thirsty)
  happy     jumps with joy
  alert     found something serious: "!" and a sweat drop
  error     something failed: X_X eyes and a red screen
  judging   you pressed Run without the data it needs: arms crossed, eyebrow up
"""

from __future__ import annotations

from dataclasses import dataclass, replace

WIDTH, HEIGHT = 48, 52

PALETTE = {
    "K": "#0b0f14",  # outline
    "B": "#1d2836",  # head
    "b": "#33465e",  # head light
    "W": "#f4f7f2",  # face
    "O": "#ffa31a",  # beak / feet
    "o": "#cc6a0a",  # beak / feet shade
    "J": "#17191d",  # hoodie
    "j": "#353a44",  # hoodie seams and light
    "r": "#4b5361",  # rim light around the hoodie, so black reads on a dark background
    "G": "#39ff14",  # neon green: drawstrings, logo, code
    "g": "#1a8f08",  # dark green
    "R": "#a7b3bf",  # lens rim / laptop light
    "C": "#8fdcf5",  # lens glass
    "c": "#e6fbff",  # glass shine
    "D": "#7a5230",  # lens handle
    "d": "#a9764a",  # lens handle light
    "m": "#c8f5d2",  # screen glow on his face
    "L": "#4a525c",  # laptop
    "l": "#2a3038",  # laptop shade
    "S": "#062b12",  # laptop screen
    "E": "#5c0d0d",  # error screen
    "A": "#4fc3f7",  # water
    "a": "#d6f3ff",  # bottle
    "X": "#ff4040",  # alert / error
    "Y": "#7fdcff",  # sweat and water drops
    "Z": "#fff27a",  # sparkle
    "Q": "#8a9099",  # smoke
}
EFFECTS = set("XYZQ")        # drawn after the outline, so they are not outlined


@dataclass(frozen=True)
class Pose:
    dx: int = 0
    dy: int = 0
    eyes: str = "open"        # open, blink, happy, wide, dead, judge
    look: tuple[int, int] = (0, 0)
    arms: str = "down"        # down, up, type1, type2, scan, drink, crossed
    laptop: str = "arm"       # none, arm (closed, under his arm), front (screen to you), back (screen to him)
    screen: str = "code"      # code, search, ai, error
    phase: int = 0            # animation step for screens and effects
    spy: tuple[int, int] | None = None   # magnifier at his eye, offset while he looks around
    bottle: int = -1          # -1 none, 0/1 tilt
    alert: bool = False
    smoke: bool = False
    brow: bool = False        # raised eyebrow
    sparkle: int = -1
    squash: int = 0           # feet spread when landing
    tap: bool = False         # tapping a foot


class Grid:
    def __init__(self, width: int = WIDTH, height: int = HEIGHT) -> None:
        self.width, self.height = width, height
        self.cells = [["."] * width for _ in range(height)]

    def put(self, x: int, y: int, color: str) -> None:
        if 0 <= x < self.width and 0 <= y < self.height:
            self.cells[y][x] = color

    def get(self, x: int, y: int) -> str:
        return self.cells[y][x] if 0 <= x < self.width and 0 <= y < self.height else "."

    def ellipse(self, cx: float, cy: float, rx: float, ry: float, color: str) -> None:
        for y in range(int(cy - ry) - 1, int(cy + ry) + 2):
            for x in range(int(cx - rx) - 1, int(cx + rx) + 2):
                if ((x + 0.5 - cx) / rx) ** 2 + ((y + 0.5 - cy) / ry) ** 2 <= 1:
                    self.put(x, y, color)

    def rect(self, x0: int, y0: int, x1: int, y1: int, color: str) -> None:
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                self.put(x, y, color)

    def line(self, x0: int, y0: int, x1: int, y1: int, color: str, width: int = 1) -> None:
        steps = max(abs(x1 - x0), abs(y1 - y0), 1)
        for i in range(steps + 1):
            x = round(x0 + (x1 - x0) * i / steps)
            y = round(y0 + (y1 - y0) * i / steps)
            self.rect(x, y, x + width - 1, y + width - 1, color)

    def outline(self) -> None:
        solid = [[c != "." for c in row] for row in self.cells]
        for y in range(self.height):
            for x in range(self.width):
                if solid[y][x]:
                    continue
                near = [self.cells[y + oy][x + ox] for ox, oy in ((1, 0), (-1, 0), (0, 1), (0, -1))
                        if 0 <= x + ox < self.width and 0 <= y + oy < self.height and solid[y + oy][x + ox]]
                if near:
                    self.cells[y][x] = "r" if all(c in "Jj" for c in near) else "K"

    def rows(self) -> list[str]:
        return ["".join(row) for row in self.cells]


def draw(pose: Pose) -> list[str]:
    """One frame of Tux as rows of palette letters ('.' = transparent)."""
    g = Grid()
    X, Y = 24 + pose.dx, 6 + pose.dy           # top-center of the hood

    # feet
    spread, tap = pose.squash, 1 if pose.tap else 0
    g.ellipse(X - 6 - spread, Y + 41.5, 4.2, 1.8, "O")
    g.ellipse(X + 6 + spread, Y + 41.5 - tap, 4.2, 1.8, "O")
    g.rect(X - 9 - spread, Y + 42, X - 3 - spread, Y + 42, "o")
    g.rect(X + 3 + spread, Y + 42 - tap, X + 9 + spread, Y + 42 - tap, "o")

    # hoodie: body, shading, kangaroo pocket, hem and a tiny magnifier logo
    g.ellipse(X, Y + 29, 12.5, 13, "J")
    g.ellipse(X - 6, Y + 26, 3, 6, "j")
    g.ellipse(X - 5.5, Y + 26, 2.2, 5.2, "J")
    g.rect(X - 6, Y + 33, X + 5, Y + 37, "j")
    g.rect(X - 5, Y + 34, X + 4, Y + 37, "J")
    g.rect(X - 9, Y + 39, X + 8, Y + 39, "j")

    # sleeves
    tip = _arms(g, X, Y, pose.arms)

    # hood, then the face inside it
    g.ellipse(X, Y + 12.5, 12.5, 11.5, "J")
    g.ellipse(X - 5, Y + 6, 4, 3, "j")
    g.ellipse(X - 5, Y + 6.5, 3.2, 2.2, "J")
    g.ellipse(X, Y + 14, 9.6, 8.6, "j")
    g.ellipse(X, Y + 14, 8.5, 7.6, "B")
    g.ellipse(X - 4, Y + 10, 3, 2, "b")
    g.ellipse(X - 3.5, Y + 15, 3.4, 4, "W")
    g.ellipse(X + 3.5, Y + 15, 3.4, 4, "W")
    g.rect(X - 1, Y + 16, X, Y + 18, "W")
    _eyes(g, X, Y, pose)

    # beak (open when something broke)
    g.rect(X - 3, Y + 19, X + 2, Y + 19, "O")
    g.rect(X - 2, Y + 20, X + 1, Y + 20, "O" if pose.eyes != "dead" else "K")
    g.rect(X - 1, Y + 21, X, Y + 21, "o")

    # drawstrings
    g.line(X - 3, Y + 22, X - 4, Y + 27, "G")
    g.line(X + 2, Y + 22, X + 2, Y + 26, "G")

    if pose.laptop == "arm":
        g.rect(X - 15, Y + 25, X - 11, Y + 37, "L")
        g.rect(X - 15, Y + 25, X - 15, Y + 37, "R")
        g.rect(X - 11, Y + 25, X - 11, Y + 37, "l")
        g.put(X - 13, Y + 30, "G")
        g.put(X - 13, Y + 31, "G")
        g.line(X - 12, Y + 33, X - 8, Y + 35, "J", 2)       # his flipper holding it
    elif pose.laptop == "front":
        _laptop(g, X, Y, pose.screen, pose.phase)
    elif pose.laptop == "back":
        _laptop_back(g, X, Y, pose.phase)
    if pose.spy:
        _spyglass(g, X + 3 + pose.spy[0], Y + 15 + pose.spy[1], tip, pose.look)
    if pose.bottle >= 0:
        _bottle(g, X, Y, pose.bottle)

    g.outline()
    _effects(g, X, Y, pose)
    return g.rows()


def _arms(g: Grid, X: int, Y: int, kind: str) -> tuple[int, int]:
    """Draw both sleeves; returns where the right flipper ends (for what it holds)."""
    if kind == "crossed":
        g.ellipse(X, Y + 29.5, 11.5, 3.2, "j")             # folded arms, a band across the chest
        g.ellipse(X, Y + 29.5, 10.5, 2.2, "J")
        g.line(X - 3, Y + 27, X + 2, Y + 32, "j")           # where the sleeves cross
        g.rect(X - 12, Y + 28, X - 11, Y + 31, "j")
        g.rect(X + 10, Y + 28, X + 11, Y + 31, "j")
        return X, Y + 30
    reach = {
        "down": ((2, 33, 35), (2, 33, 35)),
        "up": ((5, 13, 16), (5, 13, 16)),
        "type1": ((-1, 33, 34), (-3, 32, 33)),
        "type2": ((-3, 32, 33), (-1, 33, 34)),
        "spy": ((2, 33, 35), (4, 22, 25)),
        "drink": ((-2, 33, 34), (3, 16, 19)),
    }[kind]
    tip = (X, Y)
    for side, (out, top, bottom) in ((-1, reach[0]), (1, reach[1])):
        base_x = X + side * 11 - (1 if side < 0 else 0)
        for i in range(4):
            g.line(base_x, Y + 23 + i, base_x + side * out, Y + top + i * (bottom - top) // 3, "J", 2)
        end_x, end_y = base_x + side * out, Y + bottom
        g.line(end_x, end_y - 2, end_x + side, end_y, "j", 1)     # cuff
        if side > 0:
            tip = (end_x + 1, Y + (top + bottom) // 2)
    return tip


def _eyes(g: Grid, X: int, Y: int, pose: Pose) -> None:
    lx, ly = pose.look
    for side in (-1, 1):
        ex = X + side * 3 + (0 if side > 0 else -1)
        if pose.eyes == "blink":
            g.rect(ex - 1, Y + 16, ex + 2, Y + 16, "K")
        elif pose.eyes == "happy":
            g.rect(ex - 1, Y + 15, ex + 2, Y + 15, "K")
            g.put(ex - 2, Y + 16, "K")
            g.put(ex + 3, Y + 16, "K")
        elif pose.eyes == "wide":
            g.rect(ex, Y + 14, ex + 1, Y + 15, "K")
        elif pose.eyes == "dead":
            for d in range(3):
                g.put(ex - 1 + d, Y + 14 + d, "K")
                g.put(ex + 1 - d, Y + 14 + d, "K")
        elif pose.eyes == "judge":
            g.rect(ex - 1, Y + 14, ex + 2, Y + 14, "B")      # heavy lid
            g.rect(ex - 1, Y + 15, ex + 2, Y + 15, "K")
            g.rect(ex + lx, Y + 16, ex + 1 + lx, Y + 16, "K")
        else:
            g.rect(ex + lx, Y + 14 + ly, ex + 1 + lx, Y + 16 + ly, "K")
            g.put(ex + lx, Y + 14 + ly, "W")       # shine
    if pose.eyes == "judge":
        # one eyebrow flat, the other up when he really judges you
        g.rect(X - 6, Y + 12, X - 2, Y + 12, "K")
        if pose.brow:
            g.line(X + 1, Y + 11, X + 5, Y + 9, "K")
        else:
            g.rect(X + 1, Y + 12, X + 5, Y + 12, "K")


def _spyglass(g: Grid, cx: int, cy: int, tip: tuple[int, int], look: tuple[int, int]) -> None:
    """A magnifier held up to his right eye: a short thick handle and a big magnified eye inside."""
    g.line(cx + 3, cy + 4, tip[0] - 3, tip[1] - 1, "D", 3)
    g.line(cx + 3, cy + 4, tip[0] - 4, tip[1] - 2, "d", 1)
    g.rect(tip[0] - 3, tip[1] - 2, tip[0], tip[1] + 1, "j")     # the sleeve cuff gripping the handle
    g.rect(tip[0] - 2, tip[1] - 1, tip[0] - 1, tip[1], "J")
    g.ellipse(cx + 0.5, cy + 0.5, 5.4, 5.4, "R")
    g.ellipse(cx + 0.5, cy + 0.5, 4.2, 4.2, "C")
    g.ellipse(cx + 0.5, cy + 0.5, 3.1, 3.1, "W")
    lx, ly = look
    g.rect(cx - 1 + lx, cy - 1 + ly, cx + 1 + lx, cy + 1 + ly, "K")
    g.put(cx - 1 + lx, cy - 1 + ly, "W")
    g.rect(cx - 3, cy - 4, cx - 2, cy - 4, "c")          # shine on the glass
    g.put(cx - 4, cy - 3, "c")


def _laptop_back(g: Grid, X: int, Y: int, phase: int) -> None:
    """The laptop seen from behind: he looks at the screen, you see the lid and its sticker."""
    for y in range(Y + 17, Y + 20):                      # green glow of the screen on his face
        for x in range(X - 6, X + 6):
            if g.get(x, y) == "W":
                g.put(x, y, "m")
    g.rect(X - 11, Y + 27, X + 10, Y + 38, "L")
    g.rect(X - 11, Y + 27, X + 10, Y + 27, "R")
    g.rect(X - 11, Y + 38, X + 10, Y + 38, "l")
    g.ellipse(X - 0.5, Y + 32, 2.6, 2.6, "G")             # sticker: a little magnifier
    g.ellipse(X - 0.5, Y + 32, 1.4, 1.4, "L")
    g.line(X + 2, Y + 34, X + 3, Y + 35, "G", 1)
    for side, up in ((-1, phase % 2), (1, 1 - phase % 2)):   # flipper tips over the lid, typing
        x = X - 7 if side < 0 else X + 5
        top = Y + 24 + (0 if up else 1)
        g.rect(x, top, x + 2, Y + 26, "j")
        g.rect(x + 1, top + 1, x + 1, Y + 26, "J")


def _bottle(g: Grid, X: int, Y: int, tilt: int) -> None:
    """A water bottle at his beak, a bit more upside down on every other frame."""
    end = (X + 9, Y + 12) if tilt == 0 else (X + 8, Y + 10)
    g.line(X + 4, Y + 17, end[0], end[1], "a", 5)
    g.line(X + 5, Y + 17, end[0] + 1, end[1] + 1, "A", 3)
    g.line(X + 5, Y + 15, X + 7, Y + 15, "a")          # label
    g.rect(X + 2, Y + 18, X + 4, Y + 19, "G")      # cap at the beak


def _laptop(g: Grid, X: int, Y: int, screen: str, phase: int) -> None:
    g.rect(X - 10, Y + 27, X + 9, Y + 37, "L")
    g.rect(X - 9, Y + 28, X + 8, Y + 36, "E" if screen == "error" else "S")
    g.rect(X - 12, Y + 38, X + 11, Y + 39, "L")
    g.rect(X - 12, Y + 39, X + 11, Y + 39, "l")
    left, top = X - 9, Y + 28
    if screen == "code":
        lines = [(1, 12), (3, 8), (1, 14), (5, 10), (1, 6)]
        for row in range(4):
            start, length = lines[(row + phase) % len(lines)]
            if row == 3 and phase % 2:
                length = max(2, length // 2)
            g.rect(left + start, top + 1 + row * 2, left + start + length - 1, top + 1 + row * 2, "G")
    elif screen == "search":
        for row in range(4):
            g.rect(left + 1, top + 1 + row * 2, left + 3, top + 1 + row * 2, "g")
            g.rect(left + 5, top + 1 + row * 2, left + 14, top + 1 + row * 2, "G" if row == phase % 4 else "g")
    elif screen == "ai":
        g.rect(left + 6, top + 2, left + 11, top + 6, "g")         # a little chip
        g.rect(left + 7, top + 3, left + 10, top + 5, "G")
        for pin in range(3):
            g.put(left + 7 + pin + (pin > 0), top + 1, "g")
            g.put(left + 7 + pin + (pin > 0), top + 7, "g")
        for dot in range(3):
            g.put(left + 6 + dot * 2, top + 8, "G" if dot <= phase % 3 else "S")
    elif screen == "error":
        for d in range(5):
            g.put(left + 6 + d, top + 2 + d, "X")
            g.put(left + 10 - d, top + 2 + d, "X")


def _effects(g: Grid, X: int, Y: int, pose: Pose) -> None:
    if pose.alert:
        g.rect(4, 4, 6, 12, "X")
        g.rect(4, 15, 6, 17, "X")
        g.ellipse(X + 13, Y + 11, 1.6, 2.4, "Y")
        g.put(X + 13, Y + 8, "Y")
    if pose.smoke:
        for i, (sx, sy) in enumerate(((X - 8, Y - 1), (X + 7, Y - 2), (X - 1, Y - 4))):
            rise = (pose.phase + i) % 3
            g.ellipse(sx, sy - rise, 1.8, 1.4, "Q")
        g.rect(41, 3, 43, 10, "X")
        g.rect(41, 13, 43, 15, "X")
    if pose.laptop == "back":
        for i, (sx, sy) in enumerate(((X - 13, Y + 22), (X + 12, Y + 20), (X - 11, Y + 17), (X + 14, Y + 24))):
            if (i + pose.phase) % 3 == 0:                 # bits of code flying out
                g.put(sx, sy - pose.phase % 2, "Z" if i % 2 else "Y")
    if pose.bottle >= 0:
        for i, (sx, sy) in enumerate(((X + 15, Y + 4), (X + 17, Y + 9), (X - 12, Y + 6), (X + 13, Y))):
            if (i + pose.phase) % 2 == 0:
                g.put(sx, sy, "Y")
                g.put(sx, sy + 1, "Y")
    if pose.sparkle >= 0:
        for sx, sy in ((6, 10), (41, 6), (43, 24), (4, 28))[pose.sparkle % 2::2]:
            for ox, oy in ((0, 0), (1, 0), (-1, 0), (0, 1), (0, -1), (2, 0), (-2, 0), (0, 2), (0, -2)):
                g.put(sx + ox, sy + oy, "Z")


BASE = Pose()

ANIMATIONS: dict[str, list[tuple[Pose, int]]] = {
    "idle": [(BASE, 1400), (replace(BASE, eyes="blink"), 140), (BASE, 900), (replace(BASE, dy=1), 500),
             (replace(BASE, look=(1, 0)), 700), (replace(BASE, look=(-1, 0)), 700), (BASE, 600)],
    "scanning": [(replace(BASE, arms="spy", spy=spy, look=look), ms)
                 for spy, look, ms in (((0, 0), (0, 0), 300), ((1, 0), (1, 0), 220), ((1, 1), (1, 1), 220),
                                       ((0, 1), (0, 1), 220), ((-1, 0), (-1, 0), 300), ((0, -1), (0, -1), 220))],
    "working": [(replace(BASE, arms="type1" if i % 2 else "type2", laptop="back", phase=i, look=(0, 1)), 150)
                for i in range(6)],
    "drinking": [(replace(BASE, arms="drink", laptop="front", screen="ai", eyes="happy", bottle=i % 2, phase=i,
                          dy=-(i % 2)), ms) for i, ms in enumerate((220, 160, 160, 160, 160, 380))],
    "happy": [(replace(BASE, laptop="none", arms="up", eyes="happy", dy=dy, sparkle=i % 2, squash=sq), ms)
              for i, (dy, sq, ms) in enumerate(((0, 1, 120), (-2, 0, 90), (-4, 0, 110), (-5, 0, 140), (-4, 0, 110),
                                                (-2, 0, 90), (0, 1, 160)))],
    "alert": [(replace(BASE, eyes="wide", alert=True, dx=dx), ms)
              for dx, ms in ((0, 220), (-1, 70), (1, 70), (-1, 70), (1, 70), (0, 500))],
    "error": [(replace(BASE, laptop="front", screen="error", eyes="dead", smoke=True, phase=i, dx=dx), ms)
              for i, (dx, ms) in enumerate(((0, 260), (-1, 80), (1, 80), (0, 260), (0, 260), (0, 260)))],
    "judging": [(replace(BASE, laptop="none", arms="crossed", eyes="judge", look=(lx, 0), brow=brow, tap=tap), ms)
                for lx, brow, tap, ms in ((0, False, False, 700), (0, True, False, 900), (0, True, True, 220),
                                          (0, True, False, 220), (0, True, True, 220), (0, True, False, 700),
                                          (-1, False, False, 600))],
}


def frames(reaction: str) -> list[tuple[list[str], int]]:
    """(pixel rows, delay in ms) for every frame of a reaction."""
    return [(draw(pose), delay) for pose, delay in ANIMATIONS[reaction]]


def photo_rows(rows: list[str], scale: int, background: str) -> str:
    """Pixel rows as Tk PhotoImage.put() data, each pixel scaled to a scale x scale block."""
    out = []
    for row in rows:
        line = "{" + " ".join(" ".join([PALETTE.get(c, background)] * scale) for c in row) + "}"
        out.extend([line] * scale)
    return " ".join(out)


def to_svg(rows: list[str], scale: int = 6) -> str:
    """One frame as a crisp SVG (for the README and docs)."""
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{len(rows[0]) * scale}" height="{len(rows) * scale}" '
             f'viewBox="0 0 {len(rows[0])} {len(rows)}" shape-rendering="crispEdges">']
    for y, row in enumerate(rows):
        x = 0
        while x < len(row):
            color = row[x]
            run = 1
            while x + run < len(row) and row[x + run] == color:
                run += 1
            if color != ".":
                parts.append(f'<rect x="{x}" y="{y}" width="{run}" height="1" fill="{PALETTE[color]}"/>')
            x += run
    parts.append("</svg>")
    return "".join(parts)
