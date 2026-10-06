"""Python twin of the data-viz palette validator.

Computes, rather than eyeballs, the checks that can be measured from colour
alone: the OKLCH lightness band, the chroma floor, CVD separation under the
Machado-Oliveira-Fernandes (2009) severity-1.0 transforms, the normal-vision
floor, and WCAG contrast against the chart surface.

Kept in lockstep with the JavaScript validator shipped with the data-viz
skill; the thresholds and matrices below are its values, not new ones.

    python3 tools/palette_check.py "#2a78d6,#eb6834,#1baf7a" --mode light
"""

from __future__ import annotations

import argparse
import math
import re
import sys

BAND = {"light": (0.43, 0.77), "dark": (0.48, 0.67)}   # OKLCH L
CHROMA_FLOOR = 0.10                                     # OKLCH C
CVD_TARGET, CVD_FLOOR = 8.0, 6.0                        # OKLab dE x100
NORMAL_FLOOR = 15.0                                     # OKLab dE x100
CONTRAST_MIN = 3.0                                      # WCAG vs surface
DEFAULT_SURFACE = {"light": "#fcfcfb", "dark": "#1a1a19"}

MACHADO = {
    "protan": ((0.152286, 1.052583, -0.204868),
               (0.114503, 0.786281, 0.099216),
               (-0.003882, -0.048116, 1.051998)),
    "deutan": ((0.367322, 0.860646, -0.227968),
               (0.280085, 0.672501, 0.047413),
               (-0.011820, 0.042940, 0.968881)),
    "tritan": ((1.255528, -0.076749, -0.178779),
               (-0.078411, 0.930809, 0.147602),
               (0.004733, 0.691367, 0.303900)),
}

_WS = "[ \t\n\v\f\r   -   　]+"
_HEX = re.compile(r"^#?[0-9a-fA-F]{6}$")


def split_colors(raw: str) -> list[str]:
    out = []
    for part in (raw or "").split(","):
        part = re.sub(f"^{_WS}|{_WS}$", "", part)
        if part:
            out.append(part)
    return out


def _check_hex(value: str) -> str:
    if not _HEX.match(value):
        raise SystemExit(f"not a 6-digit hex colour: {value!r}")
    return value if value.startswith("#") else "#" + value


def _srgb(h: str) -> tuple[float, float, float]:
    h = _check_hex(h).lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _s2lin(c: float) -> float:
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _lin(h: str) -> tuple[float, float, float]:
    return tuple(_s2lin(c) for c in _srgb(h))


def _rel_lum(h: str) -> float:
    r, g, b = _lin(h)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_rel_lum(a), _rel_lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _oklab_from_lin(rgb) -> tuple[float, float, float]:
    r, g, b = rgb
    l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b) ** (1 / 3)
    m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b) ** (1 / 3)
    s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b) ** (1 / 3)
    return (0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
            1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
            0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s)


def oklch(h: str) -> tuple[float, float]:
    L, a, b = _oklab_from_lin(_lin(h))
    return L, math.hypot(a, b)


def _simulate(h: str, kind: str):
    r, g, b = _lin(h)
    M = MACHADO[kind]
    return tuple(min(1.0, max(0.0, M[i][0] * r + M[i][1] * g + M[i][2] * b)) for i in range(3))


def delta_e(h1: str, h2: str, kind: str | None = None) -> float:
    a = _oklab_from_lin(_simulate(h1, kind) if kind else _lin(h1))
    b = _oklab_from_lin(_simulate(h2, kind) if kind else _lin(h2))
    return 100 * math.dist(a, b)


def validate(palette: list[str], mode: str = "light", surface: str | None = None,
             pairs: str = "adjacent") -> tuple[bool, list[tuple[str, str, str]]]:
    surface = surface or DEFAULT_SURFACE[mode]
    lo, hi = BAND[mode]
    report: list[tuple[str, str, str]] = []
    ok = True

    offband = [(c, round(oklch(c)[0], 3)) for c in palette if not (lo <= oklch(c)[0] <= hi)]
    ok &= not offband
    report.append(("Lightness band", "FAIL" if offband else "PASS",
                   f"outside band: {offband}" if offband else f"all {len(palette)} inside L {lo}-{hi}"))

    lowc = [(c, round(oklch(c)[1], 3)) for c in palette if oklch(c)[1] < CHROMA_FLOOR]
    ok &= not lowc
    report.append(("Chroma floor", "FAIL" if lowc else "PASS",
                   f"below floor (reads gray): {lowc}" if lowc else f"all {len(palette)} >= {CHROMA_FLOOR}"))

    n = len(palette)
    if pairs == "all":
        pairlist = [(i, j) for i in range(n) for j in range(i + 1, n)]
    else:
        pairlist = [(i, i + 1) for i in range(n - 1)]
    label = "all-pairs" if pairs == "all" else "adjacent"

    worst = None
    for kind in ("protan", "deutan"):
        for i, j in pairlist:
            d = delta_e(palette[i], palette[j], kind)
            if worst is None or d < worst[0]:
                worst = (d, kind, palette[i], palette[j])
    if worst is None:
        report.append((f"CVD separation ({label})", "PASS", "single colour; no pair to compare"))
    else:
        d, kind, c1, c2 = worst
        status = "PASS" if d >= CVD_TARGET else ("WARN" if d >= CVD_FLOOR else "FAIL")
        ok &= status != "FAIL"
        report.append((f"CVD separation ({label})", status,
                       f"worst dE {d:.1f} ({kind}) {c1} vs {c2}; target >={CVD_TARGET}, floor {CVD_FLOOR}"))

    nworst = None
    for i, j in pairlist:
        d = delta_e(palette[i], palette[j])
        if nworst is None or d < nworst[0]:
            nworst = (d, palette[i], palette[j])
    if nworst is not None:
        d, c1, c2 = nworst
        status = "PASS" if d >= NORMAL_FLOOR else "FAIL"
        ok &= status == "PASS"
        report.append((f"Normal-vision floor ({label})", status,
                       f"worst dE {d:.1f} {c1} vs {c2}; hard floor {NORMAL_FLOOR}"))

    low = [(c, round(contrast(c, surface), 2)) for c in palette if contrast(c, surface) < CONTRAST_MIN]
    report.append(("Contrast vs surface", "WARN" if low else "PASS",
                   f"sub-{CONTRAST_MIN}:1 (relief rule: needs labels/table): {low}"
                   if low else f"all {len(palette)} >= {CONTRAST_MIN}:1 on {surface}"))
    return ok, report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("palette", help="comma-separated hex colours")
    ap.add_argument("--mode", choices=["light", "dark"], default="light")
    ap.add_argument("--surface")
    ap.add_argument("--pairs", choices=["adjacent", "all"], default="adjacent")
    args = ap.parse_args()

    palette = [_check_hex(c) for c in split_colors(args.palette)]
    ok, report = validate(palette, args.mode, args.surface, args.pairs)
    width = max(len(r[0]) for r in report)
    print(f"\n  palette: {' '.join(palette)}   mode: {args.mode}   pairs: {args.pairs}\n")
    for name, status, detail in report:
        print(f"  {name:<{width}}  {status:<4}  {detail}")
    print()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
