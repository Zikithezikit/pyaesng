"""Draw the speeds that bench.py measures as columns. The result is the text of an SVG file."""

import platform
from string import Template
from typing import List, NamedTuple

# The columns stand on BOTTOM, and the highest grid line is at TOP.
LEFT, RIGHT, TOP, BOTTOM = 54, 738, 112, 352
COLUMN_WIDTH = 26
GAP = 2
CORNER = 4
GRID_LINES = 4
# What the distance between two grid lines may stand for, in MB/s.
GRID_STEPS = (1, 2, 3, 4, 5, 10, 20, 50)
# From a grid line to its number, from a column to its gain, and from BOTTOM to the text below.
TO_NUMBER, TO_GAIN, TO_NAME, TO_DETAIL = 10, 9, 24, 43

DRAWING = Template("""\
<svg xmlns="http://www.w3.org/2000/svg" width="760" height="420" viewBox="0 0 760 420" role="img">
<title>$title</title>
<style>
text { font: 14px system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: #666 }
.title { font-size: 21px }
.gain { font-size: 16px; stroke: #fff; stroke-width: 5px; paint-order: stroke }
.title, .gain, .name { font-weight: 600; fill: #191919 }
.gain, .name, .detail { text-anchor: middle }
.number { text-anchor: end; dominant-baseline: central }
.card { fill: #fff; stroke: #e7e7e7 }
.grid { stroke: #e7e7e7 }
.base { stroke: #c2c2c2 }
.pyaes { fill: #9a9a9a }
.pyaesng { fill: #257de0 }
@media (prefers-color-scheme: dark) {
text { fill: #9c9c9c }
.title, .gain, .name { fill: #efefef }
.gain { stroke: #191919 }
.card { fill: #191919; stroke: #303030 }
.grid { stroke: #303030 }
.base { stroke: #474747 }
.pyaes { fill: #7d7d7d }
.pyaesng { fill: #338ced }
}
</style>
<rect class="card" x=".5" y=".5" width="759" height="419" rx="10"/>
<text class="title" x="24" y="40">$title</text>
<text x="24" y="64">$subtitle</text>
<rect class="pyaes" x="576" y="29" width="13" height="13" rx="3"/>
<text x="595" y="40">pyaes</text>
<rect class="pyaesng" x="660" y="29" width="13" height="13" rx="3"/>
<text x="679" y="40">pyaesng</text>
$plot
</svg>
""")


class Speeds(NamedTuple):
    """MB/s of both libraries in one operation, and the two lines of text below its columns."""

    name: str
    detail: str
    pyaes: float
    pyaesng: float

    @property
    def gain(self) -> str:
        return f"{self.pyaesng / self.pyaes:.2g}x"


def text(kind: str, x: float, y: float, words: object) -> str:
    return f'<text class="{kind}" x="{x:.1f}" y="{y:.1f}">{words}</text>'


def column(library: str, x: float, height: float) -> str:
    return (
        f'<path class="{library}" d="M{x:.1f} {BOTTOM}v{CORNER - height:.1f}'
        f"q0 -{CORNER} {CORNER} -{CORNER}h{COLUMN_WIDTH - 2 * CORNER}"
        f'q{CORNER} 0 {CORNER} {CORNER}v{height - CORNER:.1f}z"/>'
    )


def draw(measured: List[Speeds]) -> str:
    """Return the drawing, with the operations from left to right."""
    fastest = max(measured, key=lambda speeds: speeds.pyaesng)
    step = next(step for step in GRID_STEPS if step * GRID_LINES >= fastest.pyaesng)
    pixels_per_mb = (BOTTOM - TOP) / (step * GRID_LINES)
    plot = []
    for line in range(GRID_LINES + 1):
        y = BOTTOM - line * step * pixels_per_mb
        plot.append(f'<path class="{"grid" if line else "base"}" d="M{LEFT} {y:.1f}H{RIGHT}"/>')
        plot.append(text("number", LEFT - TO_NUMBER, y, line * step))
    space = (RIGHT - LEFT) / len(measured)
    for index, speeds in enumerate(measured):
        middle = LEFT + space * (index + 0.5)
        height = speeds.pyaesng * pixels_per_mb
        plot += [
            column("pyaes", middle - GAP / 2 - COLUMN_WIDTH, speeds.pyaes * pixels_per_mb),
            column("pyaesng", middle + GAP / 2, height),
            text("gain", middle + (GAP + COLUMN_WIDTH) / 2, BOTTOM - height - TO_GAIN, speeds.gain),
            text("name", middle, BOTTOM + TO_NAME, speeds.name),
            text("detail", middle, BOTTOM + TO_DETAIL, speeds.detail),
        ]
    version = ".".join(platform.python_version_tuple()[:2])
    return DRAWING.substitute(
        title=f"Up to {fastest.gain} faster than pyaes",
        subtitle=f"MB/s on {platform.python_implementation()} {version}",
        plot="\n".join(plot),
    )
