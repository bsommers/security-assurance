"""Tests for reusable composite ATO gate action (action.yml) and custom output CLI flags."""

from __future__ import annotations

import json
import re
from pathlib import Path

from security_assurance.cli import main as cli_main

ROOT = Path(__file__).resolve().parent.parent


def test_action_yml_exists_and_pins_third_party_actions_to_40_hex_shas() -> None:
    action_path = ROOT / "action.yml"
    assert action_path.is_file()
    text = action_path.read_text(encoding="utf-8")
    assert 'using: "composite"' in text
    assert "fixtures-dir:" in text
    assert "oscal-output-dir:" in text
    assert "ato-status:" in text
    assert "opa eval --fail-defined" in text

    uses_lines = [line.strip() for line in text.splitlines() if line.strip().startswith("uses:")]
    assert len(uses_lines) == 2
    for line in uses_lines:
        assert re.search(r"@[0-9a-f]{40}\b", line), f"Unpinned action reference: {line}"


def test_cli_build_all_and_evaluate_with_custom_dirs(tmp_path: Path) -> None:
    fixtures_dir = ROOT / "fixtures" / "forge-acme-incidents"
    oscal_dir = tmp_path / "oscal"
    rendered_dir = tmp_path / "rendered"

    rc_build = cli_main(
        [
            "build-all",
            "--fixtures-dir",
            str(fixtures_dir),
            "--oscal-dir",
            str(oscal_dir),
            "--rendered-dir",
            str(rendered_dir),
        ]
    )
    assert rc_build == 0
    assert (oscal_dir / "ssp-acme-incidents.json").is_file()
    assert (oscal_dir / "assessment-results-acme-incidents.json").is_file()
    assert (oscal_dir / "poam-acme-incidents.json").is_file()
    assert (oscal_dir / "component-definition-golden-template.json").is_file()
    assert (rendered_dir / "acme-incidents-SSP.md").is_file()

    poam = json.loads((oscal_dir / "poam-acme-incidents.json").read_text(encoding="utf-8"))
    assert poam["plan-of-action-and-milestones"].get("poam-items", []) == []

    rc_eval = cli_main(["evaluate", "--fixtures-dir", str(fixtures_dir)])
    assert rc_eval == 0
