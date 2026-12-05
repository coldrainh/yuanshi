#!/usr/bin/env python3
"""Generate the YuanShi brand icons from a single geometric source.

Outputs (all derived from the same constants below, so SVG and raster stay in sync):
  web/public/logo.svg       vector mark (used for docs / favicon fallbacks)
  web/public/logo.png       512x512 RGBA, transparent outside the badge
  web/src/app/icon.png      512x512 RGBA (Next.js <link rel="icon">)
  web/src/app/favicon.ico   16/32/48/64 multi-size icon

Design: a rounded-square badge carrying a gradient, with a white "Y" monogram
whose stem fades into dashes — the monogram reads as the brand, the fading
descent reads as "trace back to the origin" (原始).

Usage:  python3 web/scripts/gen-brand-icons.py
Requires: Pillow >= 9 (rounded_rectangle). No network, no other deps.
"""

from __future__ import annotations

import pathlib
import sys

from PIL import Image, ImageDraw

# ── single source of truth, all values in the 1024x1024 design space ──────────
SIZE = 1024
RADIUS = 224          # badge corner radius (~22% = squircle-ish)
STROKE = 104          # monogram stroke width (~10% of the badge)

# Badge gradient, 135° (top-left -> bottom-right).
GRAD_FROM = (0x7C, 0x3A, 0xED)   # violet-600
GRAD_TO = (0x43, 0x38, 0xCA)     # indigo-700

# Monogram segments: (x1, y1, x2, y2, alpha). Stroke is drawn with round caps.
SEGMENTS = [
    (278, 244, 512, 480, 1.00),   # left arm
    (746, 244, 512, 480, 1.00),   # right arm
    (512, 480, 512, 670, 1.00),   # stem
    (512, 728, 512, 784, 0.50),   # fading dash: "trace back to origin"
]

SUPERSAMPLE = 3       # draw at 3072 then downsample for antialiasing
MASTER = 1024         # master raster kept in memory for deriving every size

ROOT = pathlib.Path(__file__).resolve().parents[1]   # -> web/
OUT = {
    "svg": ROOT / "public" / "logo.svg",
    "png": ROOT / "public" / "logo.png",
    "icon": ROOT / "src" / "app" / "icon.png",
    "ico": ROOT / "src" / "app" / "favicon.ico",
}
ICO_SIZES = [(16, 16), (32, 32), (48, 48), (64, 64)]


def lerp(a: int, b: int, t: float) -> int:
    return round(a + (b - a) * t)


def make_gradient(n: int) -> Image.Image:
    """Diagonal gradient in the top-left -> bottom-right direction."""
    # Build small, then upscale: the gradient is smooth so this is lossless
    # enough and avoids a per-pixel python loop at 3072^2.
    small = 256
    denom = 2 * (small - 1)
    px = []
    for y in range(small):
        for x in range(small):
            t = (x + y) / denom
            px.append((lerp(GRAD_FROM[0], GRAD_TO[0], t),
                       lerp(GRAD_FROM[1], GRAD_TO[1], t),
                       lerp(GRAD_FROM[2], GRAD_TO[2], t)))
    img = Image.new("RGB", (small, small))
    img.putdata(px)
    return img.resize((n, n), Image.BILINEAR)


def draw_monogram(w: int, scale: float) -> Image.Image:
    """Monogram layer, transparent background, white round-capped strokes."""
    layer = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    stroke = round(STROKE * scale)
    radius = stroke / 2.0
    for x1, y1, x2, y2, alpha in SEGMENTS:
        fill = (255, 255, 255, round(255 * alpha))
        d.line((x1 * scale, y1 * scale, x2 * scale, y2 * scale), fill=fill, width=stroke)
        for cx, cy in ((x1, y1), (x2, y2)):
            cx, cy = cx * scale, cy * scale
            d.ellipse((cx - radius, cy - radius, cx + radius, cy + radius), fill=fill)
    return layer


def render_master() -> Image.Image:
    w = SIZE * SUPERSAMPLE
    scale = float(SUPERSAMPLE)

    mask = Image.new("L", (w, w), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, w - 1, w - 1), radius=RADIUS * scale, fill=255
    )

    badge = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    badge.paste(make_gradient(w), (0, 0), mask)
    badge.alpha_composite(draw_monogram(w, scale))

    return badge.resize((MASTER, MASTER), Image.LANCZOS)


def build_svg() -> str:
    d_arms = f"M{SEGMENTS[0][0]} {SEGMENTS[0][1]} L{SEGMENTS[0][2]} {SEGMENTS[0][3]} L{SEGMENTS[1][0]} {SEGMENTS[1][1]}"
    d_stem = f"M{SEGMENTS[2][0]} {SEGMENTS[2][1]} V{SEGMENTS[2][3]}"
    d_dash = f"M{SEGMENTS[3][0]} {SEGMENTS[3][1]} V{SEGMENTS[3][3]}"
    hex_from = "#%02X%02X%02X" % GRAD_FROM
    hex_to = "#%02X%02X%02X" % GRAD_TO
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}" width="{SIZE}" height="{SIZE}" role="img" aria-label="YuanShi">
  <title>YuanShi</title>
  <defs>
    <linearGradient id="ys-badge" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{hex_from}"/>
      <stop offset="1" stop-color="{hex_to}"/>
    </linearGradient>
  </defs>
  <rect x="0" y="0" width="{SIZE}" height="{SIZE}" rx="{RADIUS}" ry="{RADIUS}" fill="url(#ys-badge)"/>
  <g fill="none" stroke="#FFFFFF" stroke-width="{STROKE}" stroke-linecap="round" stroke-linejoin="round">
    <path d="{d_arms}"/>
    <path d="{d_stem}"/>
    <path d="{d_dash}" stroke-opacity="{SEGMENTS[3][4]}"/>
  </g>
</svg>
"""


def main() -> int:
    master = render_master()

    OUT["svg"].write_text(build_svg(), encoding="utf-8")

    logo = master.resize((512, 512), Image.LANCZOS)
    logo.save(OUT["png"], optimize=True)
    logo.save(OUT["icon"], optimize=True)

    ico_base = master.resize((256, 256), Image.LANCZOS)
    ico_base.save(OUT["ico"], format="ICO", sizes=ICO_SIZES)

    for key, path in OUT.items():
        size = path.stat().st_size
        print(f"  {key:5s} {path.relative_to(ROOT.parent)}  {size:,} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
