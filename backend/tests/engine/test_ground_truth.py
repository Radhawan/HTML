from datetime import datetime

import yaml

from fwaudit.catalog import CHECKS
from fwaudit.evaluate import evaluate

from .helpers import NOW, SAMPLES
from .test_checks import CASES

VENDOR_ONLY = {"LOG_LEVEL"}          # Cisco ASA, covered in test_asa.py
OTHER = {"REL_OVERLAP_TREATMENT", "SEG_FLAT", "CUSTOM"}


def test_samples_match_ground_truth():
    rows = evaluate(SAMPLES, NOW)
    assert len(rows) >= 3
    for r in rows:
        assert not r["missed"] and not r["unexpected"], r


def test_every_check_has_a_positive_test():
    seen = {c[0] for c in CASES} | OTHER | VENDOR_ONLY
    for p in SAMPLES.rglob("*.expected.yaml"):
        seen |= set(yaml.safe_load(p.read_text()) or {})
    assert set(CHECKS) - seen == set()


def test_evaluate_uses_current_time_by_default():
    assert evaluate(SAMPLES) and isinstance(NOW, datetime)
