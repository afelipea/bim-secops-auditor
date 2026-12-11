import sys
from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table
from src.auditor import audit_ifc_model

app = typer.Typer(help="Zero-Trust BIM & ISO 19650 DevSecOps Auditor")
console = Console()


@app.command()
def scan(
    model_path: Path = typer.Argument(..., help="Path to the .ifc BIM model"),
    output_json: Path = typer.Option(Path("audit-report.json"), help="Output JSON report path"),
):
    """Audits an IFC model for ISO 19650 compliance and metadata leaks."""
    report = audit_ifc_model(model_path)

    table = Table(title=f"BIM DevSecOps Audit: {report.file_name}")
    table.add_column("Check", style="cyan")
    table.add_column("Result", style="bold")

    table.add_row("IFC Schema", report.ifc_schema)
    table.add_row("Total IfcProducts", str(report.total_elements))
    table.add_row("SHA-256 Integrity", report.sha256_hash[:16] + "...")
    table.add_row("ISO 19650 Naming", "PASS" if report.iso_19650_compliant else "FAIL")
    table.add_row("Security Findings", str(len(report.security_findings)))
    console.print(table)

    for finding in report.security_findings:
        console.print(f"[red]✖ {finding}[/red]")

    output_json.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    if not report.passed:
        console.print("[bold red]Gate Failed: Model blocked from CDE promotion.[/bold red]")
        sys.exit(1)

    console.print("[bold green]Gate Passed: Model cleared for CDE promotion.[/bold green]")


if __name__ == "__main__":
    app()
