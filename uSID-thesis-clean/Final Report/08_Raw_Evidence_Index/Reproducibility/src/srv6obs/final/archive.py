"""Move superseded result products out of the way of the final package.

    python -m srv6obs.final.archive --dry-run
    python -m srv6obs.final.archive

Nothing is deleted. Everything that is not raw experimental evidence or the
final package is MOVED into ``archive/pre_final_<timestamp>/results/`` with its
directory structure intact, and an inventory of the move is written beside it,
so any archived product can be found again and any archived run can still be
re-analysed in place.

Kept under ``results/``:

    P01/ P02/ P03/   the run corpus — raw captures, node state, traffic
                     manifests and the derived records regenerable from them
    EXP4/            the controlled-failure run, same structure
    FINAL/           the package this archive makes room for
"""

from __future__ import annotations

import argparse
import csv
import datetime as _datetime
import shutil
from pathlib import Path

from srv6obs.final.corpus import RESULTS, ROOT

#: Never moved: raw experimental evidence, and the final package itself.
KEEP = {"P01", "P02", "P03", "EXP4", "FINAL"}


def _size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())


def _raw_evidence(path: Path) -> str:
    """Whether the entry carries raw evidence, so the inventory says why it is
    preserved rather than deleted."""
    if path.is_file():
        return "no"
    captures = sum(1 for _ in path.rglob("*.pcap"))
    if captures:
        return f"yes — {captures} capture file(s) and their run directories"
    if any(path.rglob("manifest.sha256")):
        return "yes — run directories with raw manifests"
    return "no — derived analysis products only"


def plan() -> list[Path]:
    return sorted(entry for entry in RESULTS.iterdir() if entry.name not in KEEP)


def archive(dry_run: bool = False) -> tuple[Path, list[dict[str, object]]]:
    stamp = _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = ROOT / "archive" / f"pre_final_{stamp}" / "results"
    entries = plan()
    inventory: list[dict[str, object]] = []
    for entry in entries:
        inventory.append({
            "name": entry.name,
            "kind": "directory" if entry.is_dir() else "file",
            "from": str(entry.relative_to(ROOT)),
            "to": str((destination / entry.name).relative_to(ROOT)),
            "bytes": _size(entry),
            "files": (1 if entry.is_file()
                      else sum(1 for item in entry.rglob("*") if item.is_file())),
            "contains_raw_evidence": _raw_evidence(entry),
            "reason": ("superseded by results/FINAL — the 31-run corpus under "
                       "results/P01|P02|P03 replaces the single-run analyses, and the "
                       "final figures and workbooks replace the earlier ones"),
        })
    if dry_run:
        return destination, inventory

    destination.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        shutil.move(str(entry), str(destination / entry.name))

    manifest = destination.parent / "ARCHIVE_INVENTORY.csv"
    with manifest.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(inventory[0].keys()),
                                lineterminator="\n")
        writer.writeheader()
        writer.writerows(inventory)
    (destination.parent / "README.md").write_text(
        f"# Archived before the final results package — {stamp}\n\n"
        "Nothing here was deleted. These are the result products that the final\n"
        "package under `results/FINAL/` supersedes, moved out of the way with their\n"
        "structure intact.\n\n"
        "`ARCHIVE_INVENTORY.csv` lists every entry, its size, and whether it carries\n"
        "raw evidence. Entries marked as carrying raw evidence are earlier runs whose\n"
        "captures and manifests are complete: they can still be re-analysed in place\n"
        "with `python -m srv6obs.rederive <path>`.\n\n"
        "The active evidence corpus was NOT archived and remains under\n"
        "`results/P01`, `results/P02`, `results/P03` and `results/EXP4`.\n")
    return destination, inventory


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true",
                        help="list what would move, and move nothing")
    arguments = parser.parse_args(argv)
    destination, inventory = archive(dry_run=arguments.dry_run)
    total = sum(int(entry["bytes"]) for entry in inventory)
    verb = "would move" if arguments.dry_run else "moved"
    print(f"{verb} {len(inventory)} entr(y|ies), {total / 1e6:.0f} MB "
          f"-> {destination.relative_to(ROOT)}")
    for entry in inventory:
        print(f"  {entry['name']:<28} {int(entry['bytes']) / 1e6:>8.1f} MB  "
              f"{entry['files']:>6} files  raw evidence: {entry['contains_raw_evidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
