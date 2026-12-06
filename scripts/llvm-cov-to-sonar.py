#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Convert SwiftPM llvm-cov JSON (swift-codecov.json) to Sonar Generic Coverage XML (sonar-coverage.xml)."""

import json
import pathlib
import sys
import xml.etree.ElementTree as ET

SOURCE_MARKER = "/Sources/SwiftPQC/"


def _fill_segment_span(
    line_counts: dict[int, int],
    prev: tuple[int, int, bool, bool],
    line: int,
    col: int,
) -> None:
    p_line, p_count, p_has, p_gap = prev
    if not p_has or p_gap:
        return
    end_line = line if col > 1 else line - 1
    for ln in range(p_line, end_line + 1):
        line_counts[ln] = max(line_counts.get(ln, 0), p_count)


def extract_line_counts(segments: list) -> dict[int, int]:
    line_counts: dict[int, int] = {}
    prev: tuple[int, int, bool, bool] | None = None
    for seg in segments:
        line, col, count, has_count, is_entry = seg[0], seg[1], seg[2], seg[3], seg[4]
        is_gap = seg[5] if len(seg) > 5 else False
        if prev is not None:
            _fill_segment_span(line_counts, prev, line, col)
        if has_count and not is_gap and is_entry:
            line_counts[line] = max(line_counts.get(line, 0), count)
        prev = (line, count, has_count, is_gap)
    return line_counts


def append_file_coverage(root_el: ET.Element, file_entry: dict, repo_root: pathlib.Path) -> None:
    raw_name = file_entry["filename"]
    idx = raw_name.find(SOURCE_MARKER)
    if idx < 0:
        return
    rel = raw_name[idx + 1:]
    local_file = repo_root / rel
    if not local_file.is_file():
        return

    src_lines = local_file.read_text(encoding="utf-8").splitlines()
    line_counts = extract_line_counts(file_entry.get("segments", []))
    file_el = ET.SubElement(root_el, "file", path=rel)
    for ln in sorted(line_counts):
        if 1 <= ln <= len(src_lines) and src_lines[ln - 1].strip():
            ET.SubElement(
                file_el,
                "lineToCover",
                lineNumber=str(ln),
                covered="true" if line_counts[ln] > 0 else "false",
            )


def main() -> int:
    repo_root = pathlib.Path.cwd().resolve()
    in_path = repo_root / "swift-codecov.json"
    out_path = repo_root / "sonar-coverage.xml"
    data = json.loads(in_path.read_text(encoding="utf-8"))

    root_el = ET.Element("coverage", version="1")
    for file_entry in data["data"][0]["files"]:
        append_file_coverage(root_el, file_entry, repo_root)

    ET.indent(root_el, space="  ")
    ET.ElementTree(root_el).write(out_path, encoding="utf-8", xml_declaration=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
