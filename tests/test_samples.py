"""The scanner must agree with every hand label in samples/labels.json.

These samples were written by the author and the rules were tuned on them: passing
here is a regression check, not an accuracy claim.
"""

import json
from pathlib import Path

import pytest

from skillguard.scanner import scan_path

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
LABELS = json.loads((SAMPLES / "labels.json").read_text())
FLAG = {"high", "critical"}


def test_every_sample_folder_is_labelled():
    folders = {p.name for p in SAMPLES.iterdir() if p.is_dir()}
    assert folders == set(LABELS)
    assert {v["expect"] for v in LABELS.values()} == {"malicious", "benign"}


@pytest.mark.parametrize("name", sorted(LABELS))
def test_sample_matches_label(name):
    label = LABELS[name]
    found = scan_path(SAMPLES / name).findings
    flagged = any(f.severity in FLAG for f in found)
    assert flagged == (label["expect"] == "malicious"), [(f.rule, f.severity) for f in found]
    assert set(label["must_find"]) <= {f.rule for f in found}
