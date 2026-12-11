import argparse
import csv
import json
from pathlib import Path
from typing import List, Dict

from rich.console import Console
from rich.table import Table

from schemas import EngineReport
from providers import all_providers
from engine_service import analyze_indicators, load_config

console = Console()


def load_iocs(path: Path) -> List[str]:
    if path.suffix == ".csv":
        with open(path, newline="", encoding="utf-8") as f:
            return [row[0].strip() for row in csv.reader(f) if row]
    elif path.suffix == ".json":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data.get("indicators", [])
    else:
        raise ValueError("Unsupported input format. Use CSV or JSON.")


def summarize(report: EngineReport, out_md: Path):
    table = Table(title="IOC Enrichment Summary")
    table.add_column("Indicator")
    table.add_column("Type")
    table.add_column("Providers")
    table.add_column("Tags")

    lines = ["# IOC Enrichment Summary\n"]
    for e in report.enrichments:
        provs = ", ".join([f.provider for f in e.findings])
        tags = ", ".join(e.tags)
        table.add_row(e.indicator, e.ioc_type, provs, tags)
        lines.append(f"- **{e.indicator}** ({e.ioc_type}) – Providers: {provs}")

    console.print(table)
    with open(out_md, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def run_engine(iocs: List[str], providers: List[str], config: Dict, out_json: Path, out_md: Path):
    result = analyze_indicators(iocs, providers, config=config, limit=None)
    markdown = result.pop("markdown")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    summarize(EngineReport.model_validate(result), out_md)
    out_md.write_text(markdown, encoding="utf-8")
    for warning in result["warnings"]:
        console.print(warning, markup=False)
    return result


def main():
    parser = argparse.ArgumentParser(description="IOC Enrichment Engine")
    parser.add_argument("--input", required=True, help="Path to input file (CSV/JSON)")
    parser.add_argument("--providers", required=False, default="", help="Comma-separated providers")
    parser.add_argument("--offline", action="store_true", help="Classify indicators without external provider requests")
    parser.add_argument("--config", default="config.toml", help="Path to config.toml")
    parser.add_argument("--out-json", default="out/enriched.json", help="Path to output JSON")
    parser.add_argument("--out-md", default="out/summary.md", help="Path to output Markdown")
    args = parser.parse_args()

    try:
        config = {} if args.offline else load_config(args.config)
        iocs = load_iocs(Path(args.input))
        providers = [] if args.offline else ([p.strip() for p in args.providers.split(",") if p.strip()] or all_providers())
        run_engine(iocs, providers, config, Path(args.out_json), Path(args.out_md))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
