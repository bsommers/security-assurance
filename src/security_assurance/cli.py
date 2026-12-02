"""CLI to compile OSCAL 1.1.2 SSP bundles and run continuous assurance policy checks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from security_assurance.compiler import compile_forge_assurance_bundle
from security_assurance.policy_sim import (
    evaluate_forge_manifest_guard,
    evaluate_oscal_ssp_gate,
)


def default_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def write_bundle(
    root: Path,
    *,
    fixtures_dir: Path | None = None,
    oscal_dir: Path | None = None,
    rendered_dir: Path | None = None,
) -> Path:
    default_fixtures = root / "fixtures" / "forge-acme-incidents"
    src_fixtures = fixtures_dir if fixtures_dir is not None else default_fixtures
    bundle = compile_forge_assurance_bundle(src_fixtures)

    out_oscal = oscal_dir if oscal_dir is not None else root / "oscal"
    out_oscal.mkdir(parents=True, exist_ok=True)
    out_rendered = rendered_dir if rendered_dir is not None else root / "docs" / "rendered"
    out_rendered.mkdir(parents=True, exist_ok=True)

    (out_oscal / "component-definition-golden-template.json").write_text(
        json.dumps(bundle.component_definition, indent=2) + "\n",
        encoding="utf-8",
    )
    (out_oscal / "ssp-acme-incidents.json").write_text(
        json.dumps(bundle.ssp, indent=2) + "\n",
        encoding="utf-8",
    )
    (out_oscal / "assessment-results-acme-incidents.json").write_text(
        json.dumps(bundle.assessment_results, indent=2) + "\n",
        encoding="utf-8",
    )
    (out_oscal / "poam-acme-incidents.json").write_text(
        json.dumps(bundle.poam, indent=2) + "\n",
        encoding="utf-8",
    )
    (out_rendered / "acme-incidents-SSP.md").write_text(
        bundle.markdown_ssp,
        encoding="utf-8",
    )
    return out_oscal


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="security-assurance")
    sub = parser.add_subparsers(dest="command", required=True)
    build_p = sub.add_parser(
        "build-all", help="Deterministically compile OSCAL 1.1.2 JSON + Markdown SSP."
    )
    build_p.add_argument("--fixtures-dir", type=Path, default=None)
    build_p.add_argument("--oscal-dir", type=Path, default=None)
    build_p.add_argument("--rendered-dir", type=Path, default=None)

    eval_p = sub.add_parser(
        "evaluate", help="Evaluate manifest_guard and ssp_gate policies against Forge."
    )
    eval_p.add_argument("--fixtures-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    root = default_root()
    fixtures_dir = (
        args.fixtures_dir.resolve()
        if args.fixtures_dir is not None
        else root / "fixtures" / "forge-acme-incidents"
    )

    if args.command == "build-all":
        out_oscal = write_bundle(
            root,
            fixtures_dir=fixtures_dir,
            oscal_dir=args.oscal_dir.resolve() if args.oscal_dir is not None else None,
            rendered_dir=args.rendered_dir.resolve() if args.rendered_dir is not None else None,
        )
        print(
            f"Compiled 4 OSCAL 1.1.2 JSON models in {out_oscal} and Markdown SSP"
        )
        return 0

    if args.command == "evaluate":
        manifest = json.loads((fixtures_dir / "forge-manifest.json").read_text(encoding="utf-8"))
        release = json.loads(
            (fixtures_dir / "forge-release-artifacts.json").read_text(encoding="utf-8")
        )
        bundle = compile_forge_assurance_bundle(fixtures_dir)

        manifest_denies = evaluate_forge_manifest_guard({"manifest": manifest, "release": release})
        ssp_denies = evaluate_oscal_ssp_gate(
            {"ssp": bundle.ssp, "sar": bundle.assessment_results, "poam": bundle.poam}
        )
        summary = {
            "manifest_guard_allow": len(manifest_denies) == 0,
            "manifest_guard_denies": manifest_denies,
            "oscal_ssp_gate_allow": len(ssp_denies) == 0,
            "oscal_ssp_gate_denies": ssp_denies,
        }
        print(json.dumps(summary, indent=2))
        return 0 if not manifest_denies and not ssp_denies else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
