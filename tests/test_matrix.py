"""Enforces that TEST_MATRIX.md has no empty rows and references real tests."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

MATRIX = Path(__file__).resolve().parent.parent / "TEST_MATRIX.md"
TESTS_DIR = Path(__file__).resolve().parent
REF_RE = re.compile(r"(test_[A-Za-z0-9_]+\.py)::(test_[A-Za-z0-9_]+)")
HEADER_CELLS = {
    "ID",
    "Requirement",
    "Evidence",
    "Endpoint",
    "Screen",
    "Control",
    "From",
    "Action",
    "To",
    "Case",
    "Threat",
}


def _rows() -> Iterator[list[str]]:
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells or not any(cells):
            continue
        if all(set(cell) <= {"-", ":"} for cell in cells if cell):
            continue
        if all(cell in HEADER_CELLS for cell in cells if cell):
            continue
        yield cells


def test_matrix_exists() -> None:
    assert MATRIX.is_file()


def test_matrix_has_enough_rows() -> None:
    assert len(list(_rows())) >= 70


def test_every_row_has_evidence() -> None:
    for cells in _rows():
        evidence = cells[-1]
        assert evidence, f"empty evidence in row {cells[0]}"
        assert REF_RE.search(evidence) or "command:" in evidence, (
            f"no test or command evidence in row {cells[0]}: {evidence}"
        )


def test_every_referenced_test_exists() -> None:
    for cells in _rows():
        for file_name, test_name in REF_RE.findall(cells[-1]):
            path = TESTS_DIR / file_name
            assert path.is_file(), f"{file_name} referenced by {cells[0]} does not exist"
            source = path.read_text(encoding="utf-8")
            assert re.search(rf"^def {re.escape(test_name)}\(", source, re.MULTILINE), (
                f"{file_name}::{test_name} referenced by {cells[0]} does not exist"
            )
