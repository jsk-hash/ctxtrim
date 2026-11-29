"""Render the README terminal demo GIF (docs/demo.gif).

Dev-only tool: requires Pillow (`pip install pillow`), which is NOT a runtime
dependency of ctxtrim. All text shown mirrors real CLI output from this repo.
Run:  python tools/make_demo_gif.py
"""
from __future__ import annotations

import os
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "docs", "demo.gif")

W, H = 880, 495
FPS = 8
BG = (14, 14, 16)
CHROME = (32, 32, 36)
FG = (214, 214, 214)
DIM = (124, 128, 134)
GREEN = (94, 200, 160)
YELLOW = (224, 214, 120)
RED = (231, 110, 110)
VIOLET = (182, 146, 255)
PROMPT = "$ "


def font(size=19):
    for cand in (r"C:\Windows\Fonts\consola.ttf", r"C:\Windows\Fonts\lucon.ttf"):
        if os.path.exists(cand):
            return ImageFont.truetype(cand, size)
    return ImageFont.load_default()


F = font(19)
LH = 28
MX, MY = 26, 52


def render(lines, title="ctxtrim — terminal"):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # window chrome
    d.rectangle([0, 0, W, 34], fill=CHROME)
    for i, c in enumerate([(255, 96, 92), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 24, 10, 26 + i * 24, 22], fill=c)
    d.text((W // 2 - 110, 8), title, fill=DIM, font=font(14))
    # body
    y = MY
    for line, color in lines:
        d.text((MX, y), line, fill=color, font=F)
        y += LH
    return img


def typing_frames(cmd, n_frames, rest_frames=8):
    frames = []
    n = max(1, len(cmd) // max(1, n_frames - rest_frames))
    typed = PROMPT
    for i in range(n_frames - rest_frames):
        typed = PROMPT + cmd[3:min(len(cmd), 3 + (i + 1) * n)]
        frames.append(render([(typed, GREEN)]))
    frames.extend([render([(PROMPT + cmd[3:], GREEN)])] * rest_frames)
    return frames


def hold(lines, n_frames):
    return [render(lines)] * n_frames


def main():
    frames = []

    # scene 1: type the shrink command (2s)
    frames += typing_frames("$ ctxtrim shrink build.log", FPS * 2)

    # scene 2: before (2s)
    frames += hold([
        (PROMPT + "ctxtrim shrink build.log", GREEN),
        ("", FG),
        ("[INFO] bundling 1024 modules", FG),
        ("[INFO] bundling 1024 modules", DIM),
        ("[INFO] bundling 1024 modules", DIM),
        ("     ... 47 more identical lines ...", DIM),
        ("[ERROR] TS2339: property 'uploadUrl' does not exist on type 'Config'", RED),
        ("[ERROR] build failed with 1 error", RED),
        ("", FG),
        ("input: 1,759 chars", DIM),
    ], FPS * 2)

    # scene 3: after (3s)
    frames += hold([
        (PROMPT + "ctxtrim shrink build.log", GREEN),
        ("", FG),
        ("[INFO] bundling 1024 modules", FG),
        ("[ctxtrim repeat x50 (lines 6-55)]", VIOLET),
        ("[ERROR] TS2339: property 'uploadUrl' does not exist on type 'Config'", RED),
        ("[ERROR] build failed with 1 error", RED),
        ("", FG),
        ("ctxtrim: 1759 -> 372 chars (78.9% saved, 1 strategies)", GREEN),
        ("steps: log_dedupe: 1759->372 (collapsed 49 duplicated line(s))", DIM),
    ], FPS * 3)

    # scene 4: type + audit output (3s)
    frames += typing_frames("$ ctxtrim audit untrusted.txt", FPS * 2)
    frames += hold([
        (PROMPT + "ctxtrim audit untrusted.txt", GREEN),
        ("", FG),
        ("ctxtrim audit: risk score 75/100", YELLOW),
        ("  [HIGH] instruction-override x1 lines=2", RED),
        ("  [HIGH] exfiltration-pipe x1 lines=3", RED),
        ("  [MEDIUM] unverified-source-fetch x1 lines=3", YELLOW),
        ("", FG),
        ("heuristics only - not a guarantee", DIM),
    ], FPS * 3)

    # scene 5: verify journal (2s)
    frames += typing_frames("$ ctxtrim verify journal.jsonl", FPS * 2)
    frames += hold([
        (PROMPT + "ctxtrim verify journal.jsonl", GREEN),
        ("", FG),
        ("journal OK: 3 record(s)", GREEN),
        ("", FG),
        ("github.com/jsk-hash/ctxtrim", VIOLET),
        ("MIT - zero dependencies - deterministic", DIM),
    ], FPS * 2)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    frames[0].save(OUT, save_all=True, append_images=frames[1:],
                   duration=int(1000 / FPS), loop=0, optimize=True)
    print("gif -> {}  ({} frames, {:.1f}s @ {}fps, {:.0f} KB)".format(
        OUT, len(frames), len(frames) / FPS, FPS, os.path.getsize(OUT) / 1024))


if __name__ == "__main__":
    main()
