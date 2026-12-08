"""Start-up banner: a planet under a giant magnifying glass, and the NWG logo."""

from __future__ import annotations

from rich.console import Console, Group
from rich.table import Table
from rich.text import Text

from networkografo import __version__

# The planet (a globe with meridians and parallels). Each row is drawn from column 0.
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

# The lens is generated (see _lens_rows): a big circle centered on LENS_CENTER that
# covers the right half of the planet and shows its grid magnified, with a target.
LENS_CENTER = 27
LENS_WIDTHS = [13, 19, 23, 25, 27, 27, 27, 25, 23, 19, 13]
LENS_EDGES = [
    (".-'", "'-."), (".-'", "'-."), (".'", "'."), ("/", "\\"), ("|", "|"), ("|", "|"),
    ("|", "|"), ("\\", "/"), ("'.", ".'"), ("'-.", ".-'"), ("'-.", ".-'"),
]

# The handle, going down and to the right from the lens: row -> (start column, text).
HANDLE = {9: (37, "\\\\"), 10: (39, "\\\\"), 11: (41, "\\\\"), 12: (43, "\\\\"), 13: (45, "\\\\")}

STARS = {0: [(2, "*"), (46, "+")], 2: [(49, ".")], 7: [(47, "*")], 12: [(6, "+")], 13: [(20, ".")]}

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
    """Each lens row as (column, char, style), interior included so it covers the planet."""
    rows = []
    for row, (width, (left, right)) in enumerate(zip(LENS_WIDTHS, LENS_EDGES)):
        start = LENS_CENTER - width // 2
        cells = []
        if row in (0, len(LENS_WIDTHS) - 1):
            middle = "'" * (width - 4) if row == 0 else "." * (width - 4)
            text = (".-" + middle + "-.") if row == 0 else ("'-" + middle + "-'")
            return_cells = [(start + i, ch, STYLE["lens_edge"]) for i, ch in enumerate(text)]
            rows.append(return_cells)
            continue
        for i, ch in enumerate(left):
            cells.append((start + i, ch, STYLE["lens_edge"]))
        inner_start, inner_end = start + len(left), start + width - len(right)
        for col in range(inner_start, inner_end):
            ch, style = " ", STYLE["lens_grid"]
            if row in (3, 7):
                ch = "-"
            elif row == 5:
                ch, style = "=", "bold cyan"
            if col in (LENS_CENTER - 6, LENS_CENTER + 6):
                ch = "+" if ch in "-=" else "|"
            cells.append((col, ch, style))
        for i, ch in enumerate(right):
            cells.append((inner_end + i, ch, STYLE["lens_edge"]))
        rows.append(cells)
    # Magnified network: a target in the middle and a few hosts around it.
    marks = {(5, LENS_CENTER - 1): ("(", STYLE["target"]), (5, LENS_CENTER): ("@", STYLE["target"]),
             (5, LENS_CENTER + 1): (")", STYLE["target"]), (4, LENS_CENTER + 3): ("o", "bold bright_cyan"),
             (6, LENS_CENTER - 3): ("o", "bold bright_cyan"), (2, LENS_CENTER - 9): ("o", "bold bright_cyan"),
             (8, LENS_CENTER + 8): ("o", "bold bright_cyan")}
    for row_index, cells in enumerate(rows):
        rows[row_index] = [
            (col, *marks.get((row_index, col), (ch, style))) for col, ch, style in cells
        ]
    return rows


def artwork() -> Text:
    """The planet under a giant magnifying glass, as colored text."""
    width, height = 52, 14
    chars = [[" "] * width for _ in range(height)]
    styles = [[""] * width for _ in range(height)]
    for row, line in enumerate(PLANET):
        for col, char in enumerate(line):
            if char != " ":
                chars[row][col], styles[row][col] = char, _planet_style(char)
    for row, cells in enumerate(_lens_rows()):
        for col, char, style in cells:
            chars[row][col], styles[row][col] = char, style
    for row, (start, text) in HANDLE.items():
        for offset, char in enumerate(text):
            chars[row][start + offset], styles[row][start + offset] = char, STYLE["handle"]
    for row, stars in STARS.items():
        for col, char in stars:
            if chars[row][col] == " ":
                chars[row][col], styles[row][col] = char, STYLE["star"]

    art = Text()
    for row in range(height):
        line = Text()
        for char, style in zip(chars[row], styles[row]):
            line.append(char, style=style or None)
        line.rstrip()
        art.append_text(line)
        if row < height - 1:
            art.append("
")
    return art


def logo() -> Group:
    rows = [Text(line, style=f"bold {color}") for line, color in zip(LOGO, LOGO_COLORS)]
    rows.append(Text(""))
    rows.append(Text.assemble(("  N E T W O R K O G R A F O", "bold bright_white"), (f"  v{__version__}", "dim")))
    rows.append(Text("  map the network you are standing on", style="italic green"))
    rows.append(Text(""))
    rows.append(Text.assemble(("  [", "dim"), ("!", "bold bright_red"), ("] ", "dim"),
                              ("authorized targets only", "bright_red")))
    return Group(*rows)


def print_banner(console: Console) -> None:
    if console.width >= 88:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(vertical="middle")
        grid.add_column(vertical="middle")
        grid.add_row(artwork(), logo())
        console.print(grid)
    elif console.width >= 54:
        console.print(artwork())
        console.print(logo())
    else:
        console.print(logo())
    console.print(Text("─" * min(console.width, 90), style="dim green"))
