"""Render docs/demo/frames.json (ANSI text frames from docs/demo/record) to a GIF.

    python docs/demo/render.py docs/demo/frames.json docs/demo.gif [--font path/to/mono.ttf]

Needs Pillow. Only the SGR codes the live screen uses are understood.
"""
import argparse
import json
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

BG = (22, 24, 30)
FG = (215, 218, 224)
CAPTION_BG = (40, 44, 56)
BASE16 = [
    (0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200), (188, 63, 188), (17, 168, 205), (229, 229, 229),
    (102, 102, 102), (241, 76, 76), (35, 209, 139), (245, 245, 67), (59, 142, 234), (214, 112, 214), (41, 184, 219), (255, 255, 255),
]


def xterm256(n):
    if n < 16:
        return BASE16[n]
    if n < 232:
        n -= 16
        steps = [0, 95, 135, 175, 215, 255]
        return (steps[n // 36], steps[(n // 6) % 6], steps[n % 6])
    v = 8 + (n - 232) * 10
    return (v, v, v)


SGR = re.compile(r"\x1b\[([0-9;]*)m")


def parse(text):
    """Yield lines of (char, fg, bg, bold) cells."""
    lines = []
    fg, bg, bold = FG, None, False
    for raw in text.split("\n"):
        cells = []
        pos = 0
        for m in SGR.finditer(raw):
            for ch in raw[pos:m.start()]:
                cells.append((ch, fg, bg, bold))
            pos = m.end()
            codes = [int(c) if c else 0 for c in m.group(1).split(";")]
            i = 0
            while i < len(codes):
                c = codes[i]
                if c == 0:
                    fg, bg, bold = FG, None, False
                elif c == 1:
                    bold = True
                elif c == 22:
                    bold = False
                elif 30 <= c <= 37:
                    fg = BASE16[c - 30]
                elif 90 <= c <= 97:
                    fg = BASE16[c - 90 + 8]
                elif 40 <= c <= 47:
                    bg = BASE16[c - 40]
                elif 100 <= c <= 107:
                    bg = BASE16[c - 100 + 8]
                elif c == 39:
                    fg = FG
                elif c == 49:
                    bg = None
                elif c in (38, 48) and i + 2 < len(codes) and codes[i + 1] == 5:
                    col = xterm256(codes[i + 2])
                    if c == 38:
                        fg = col
                    else:
                        bg = col
                    i += 2
                i += 1
        for ch in raw[pos:]:
            cells.append((ch, fg, bg, bold))
        lines.append(cells)
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("frames")
    ap.add_argument("out")
    ap.add_argument("--font", default="C:/Windows/Fonts/consola.ttf")
    ap.add_argument("--bold-font", default="C:/Windows/Fonts/consolab.ttf")
    ap.add_argument("--size", type=int, default=15)
    ap.add_argument("--cols", type=int, default=104)
    ap.add_argument("--rows", type=int, default=30)
    ap.add_argument("--colors", type=int, default=64, help="GIF palette size")
    a = ap.parse_args()

    font = ImageFont.truetype(a.font, a.size)
    bold = ImageFont.truetype(a.bold_font, a.size)
    cw = round(font.getlength("M"))
    ch = round(a.size * 1.3)
    pad = 14
    cap_h = ch + 14
    W = a.cols * cw + 2 * pad
    H = a.rows * ch + 2 * pad + cap_h

    frames = json.loads(Path(a.frames).read_text(encoding="utf-8"))
    images, durations = [], []
    last_key = None
    for i, f in enumerate(frames):
        key = (f["text"], f.get("label"))
        nxt = frames[i + 1]["at"] if i + 1 < len(frames) else f["at"] + 3.0
        dur = max(60, int((nxt - f["at"]) * 1000))
        if key == last_key:
            durations[-1] += dur
            continue
        last_key = key
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, cap_h], fill=CAPTION_BG)
        d.text((pad, 7), f.get("label", ""), font=bold, fill=(255, 255, 255))
        for y, cells in enumerate(parse(f["text"])[: a.rows]):
            for x, (c, fg, bg, b) in enumerate(cells[: a.cols]):
                px, py = pad + x * cw, cap_h + pad + y * ch
                if bg is not None:
                    d.rectangle([px, py, px + cw, py + ch], fill=bg)
                if c == "█":
                    d.rectangle([px, py + 2, px + cw, py + ch - 2], fill=fg)
                elif c != " ":
                    d.text((px, py), c, font=bold if b else font, fill=fg)
        images.append(img.convert("P", palette=Image.ADAPTIVE, colors=a.colors))
        durations.append(dur)
    if not images:
        sys.exit("no frames")
    durations[-1] = max(durations[-1], 3000)
    images[0].save(a.out, save_all=True, append_images=images[1:], duration=durations, loop=0, optimize=True, disposal=1)
    print(f"{a.out}: {len(images)} frames, {sum(durations) / 1000:.1f}s, {W}x{H}")


if __name__ == "__main__":
    main()
