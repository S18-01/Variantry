"""The threat model must stay true: every test it cites must exist."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_threat_model_cites_only_existing_tests():
    doc = (ROOT / "docs" / "THREAT_MODEL.md").read_text()
    cited = set(re.findall(r"`(test_\w+)`", doc))
    defined = set()
    for p in (ROOT / "tests").glob("test_*.py"):
        defined |= set(re.findall(r"^def (test_\w+)", p.read_text(), re.M))
    missing = sorted(cited - defined)
    assert cited and not missing, f"THREAT_MODEL.md cites tests that don't exist: {missing}"


def test_every_threat_has_a_test_or_is_marked_residual():
    rows = [l for l in (ROOT / "docs" / "THREAT_MODEL.md").read_text().splitlines() if re.match(r"\| T\d+ \|", l)]
    assert len(rows) >= 15
    for r in rows:
        last = r.rstrip("|").rsplit("|", 1)[-1]
        assert "`test_" in last or "residual" in last, r[:60]
