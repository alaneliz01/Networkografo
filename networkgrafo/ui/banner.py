"""Start-up banner: a planet under a giant magnifying glass, and the NWG logo."""

from __future__ import annotations

from rich.console import Console, Group
from rich.table import Table
from rich.text import Text

from networkgrafo import __version__
from networkgrafo.core.i18n import tr

# The planet: a globe with meridians and parallels, drawn from column 0.
PLANET = [
    "     .-'''''''''-.",
    "   .'   :     :   '.",
    "  /-----:-----:-----\\",
    " |      :     :      |",
    " |------:-----:------|",
    "|=======:=====:=======|",
    " |------:-----:------|",
    " |      :     :      |",
    "  \\-----:-----:-----/",
    "   '.   :     :   .'",
    "     '-.........-'",
]

# The lens is generated in _lens_rows(): a big circle centered on LENS_CENTER that
# covers the right half of the planet and shows its grid magnified, with a target.
LENS_CENTER = 27
LENS_WIDTHS = [13, 19, 23, 25, 27, 27, 27, 25, 23, 19, 13]
LENS_EDGES = [
    ("", ""), (".-'", "'-."), (".'", "'."), ("/", "\\"), ("|", "|"), ("|", "|"),
    ("|", "|"), ("\\", "/"), ("'.", ".'"), ("'-.", ".-'"), ("", ""),
]

# The handle goes down and to the right from the lens: row -> (start column, text).
HANDLE = {9: (37, "\\\\\\\\"), 10: (39, "\\\\\\\\"), 11: (41, "\\\\\\\\"), 12: (43, "\\\\\\\\"), 13: (45, "\\\\\\\\")}

STARS = {0: [(2, "*"), (46, "+")], 2: [(49, ".")], 7: [(47, "*")], 12: [(6, "+")], 13: [(20, ".")]}

WIDTH, HEIGHT = 52, 14

LOGO = [
    "███╗   ██╗██╗    ██╗ ██████╗ ",
    "████╗  ██║██║    ██║██╔════╝ ",
    "██╔██╗ ██║██║ █╗ ██║██║  ███╗",
    "██║╚██╗██║██║███╗██║██║   ██║",
    "██║ ╚████║╚███╔███╔╝╚██████╔╝",
    "╚═╝  ╚═══╝ ╚══╝╚══╝  ╚═════╝ ",
]
LOGO_COLORS = ["#00ff9c", "#00f0a8", "#00e0b8", "#00d0c8", "#00c0d8", "#00b0e8"]

STYLE = {
    "planet_edge": "green",
    "planet_grid": "dim green",
    "equator": "bold bright_green",
    "lens_edge": "bold bright_cyan",
    "lens_grid": "cyan",
    "lens_equator": "bold cyan",
    "node": "bold bright_cyan",
    "target": "bold bright_red",
    "handle": "bold yellow",
    "star": "dim white",
}


def _planet_style(char: str) -> str:
    if char == "=":
        return STYLE["equator"]
    if char in ":-":
        return STYLE["planet_grid"]
    return STYLE["planet_edge"]


def _lens_rows() -> list[list[tuple[int, str, str]]]:
    """Each lens row as (column, char, style). The interior is included so it covers the planet."""
    last = len(LENS_WIDTHS) - 1
    rows = []
    for row, (width, (left, right)) in enumerate(zip(LENS_WIDTHS, LENS_EDGES)):
        start = LENS_CENTER - width // 2
        if row in (0, last):
            text = ".-" + "'" * (width - 4) + "-." if row == 0 else "'-" + "." * (width - 4) + "-'"
            rows.append([(start + i, char, STYLE["lens_edge"]) for i, char in enumerate(text)])
            continue
        cells = [(start + i, char, STYLE["lens_edge"]) for i, char in enumerate(left)]
        inner_start, inner_end = start + len(left), start + width - len(right)
        for col in range(inner_start, inner_end):
            char, style = " ", STYLE["lens_grid"]
            if row in (3, 7):
                char = "-"
            elif row == 5:
                char, style = "=", STYLE["lens_equator"]
            if col in (LENS_CENTER - 6, LENS_CENTER + 6):
                char = "+" if char in "-=" else "|"
            cells.append((col, char, style))
        cells += [(inner_end + i, char, STYLE["lens_edge"]) for i, char in enumerate(right)]
        rows.append(cells)

    # The magnified network: a target in the middle and a few hosts around it.
    c = LENS_CENTER
    marks = {
        (5, c - 1): ("(", STYLE["target"]), (5, c): ("@", STYLE["target"]), (5, c + 1): (")", STYLE["target"]),
        (4, c + 3): ("o", STYLE["node"]), (6, c - 3): ("o", STYLE["node"]),
        (2, c - 8): ("o", STYLE["node"]), (8, c + 8): ("o", STYLE["node"]),
    }
    return [
        [(col, *marks.get((row, col), (char, style))) for col, char, style in cells]
        for row, cells in enumerate(rows)
    ]


def artwork() -> Text:
    """The planet under a giant magnifying glass, as colored text."""
    chars = [[" "] * WIDTH for _ in range(HEIGHT)]
    styles = [[""] * WIDTH for _ in range(HEIGHT)]

    def put(row: int, col: int, char: str, style: str) -> None:
        chars[row][col], styles[row][col] = char, style

    for row, line in enumerate(PLANET):
        for col, char in enumerate(line):
            if char != " ":
                put(row, col, char, _planet_style(char))
    for row, cells in enumerate(_lens_rows()):
        for col, char, style in cells:
            put(row, col, char, style)
    for row, (start, text) in HANDLE.items():
        for offset, char in enumerate(text):
            put(row, start + offset, char, STYLE["handle"])
    for row, stars in STARS.items():
        for col, char in stars:
            if chars[row][col] == " ":
                put(row, col, char, STYLE["star"])

    art = Text()
    for row in range(HEIGHT):
        line = Text()
        for char, style in zip(chars[row], styles[row]):
            line.append(char, style=style or None)
        line.rstrip()
        art.append_text(line)
        if row < HEIGHT - 1:
            art.append("\n")
    return art


def logo() -> Group:
    rows = [Text(line, style=f"bold {color}") for line, color in zip(LOGO, LOGO_COLORS)]
    rows += [
        Text(""),
        Text.assemble(("  N E T W O R K G R A F O", "bold bright_white"), (f"  v{__version__}", "dim")),
        Text("  " + tr("map the network you are standing on", "mapea la red en la que estás parado"),
             style="italic green"),
        Text(""),
        Text.assemble(("  [", "dim"), ("!", "bold bright_red"), ("] ", "dim"), (tr("authorized targets only", "solo objetivos autorizados"), "bright_red")),
    ]
    return Group(*rows)


def print_banner(console: Console) -> None:
    """Art and logo side by side on wide terminals, stacked on medium ones, logo only on narrow ones."""
    if console.width >= 88:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(vertical="middle")
        grid.add_column(vertical="middle")
        grid.add_row(artwork(), logo())
        console.print(grid)
    elif console.width >= WIDTH + 2:
        console.print(artwork())
        console.print(logo())
    else:
        console.print(logo())
    console.print(Text("─" * min(console.width, 90), style="dim green"))
