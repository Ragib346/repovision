from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from repovision.generator import generate_readme_content
from repovision.scanner import scan_repository
from repovision.security import SecurityFinding
from repovision.validator import merge_readme_sections, validate_readme
from repovision.vision import collect_visuals

app = typer.Typer(
    name="repovision",
    help="AI & Cybersecurity-powered CLI tool that analyzes code AST, secrets, and UI display to generate verified README.md files.",
    add_completion=False,
)
console = Console()

def display_security_report(findings: list[SecurityFinding]) -> None:
    if not findings:
        console.print("[bold green]? Security Check Passed:[/bold green] No exposed API keys or hardcoded secrets found.")
        return
    table = Table(title="? Security Risks Detected (Redacted Before AI Processing)", border_style="red")
    table.add_column("File", style="cyan", no_wrap=True)
    table.add_column("Line", style="magenta", justify="right")
    table.add_column("Risk Type", style="bold red")
    table.add_column("Detected Snippet", style="yellow")
    for item in findings:
        line_str = str(item.line_number) if item.line_number > 0 else "File"
        table.add_row(item.file_path, line_str, item.secret_type, item.snippet)
    console.print(table)

@app.command()
def scan(
    path: str = typer.Argument(".", help="Path to the project directory to scan."),
) -> None:
    """Run a standalone cybersecurity secret & AST structure scan on a project directory."""
    target = Path(path).resolve()
    if not target.exists() or not target.is_dir():
        console.print(f"[bold red]Error:[/bold red] Directory '{target}' does not exist.")
        raise typer.Exit(code=1)
    with console.status(f"[bold cyan]Scanning '{target.name}' for exposed secrets & AST symbols...[/bold cyan]"):
        result = scan_repository(str(target))
    console.print(f"\nScanned [bold]{result.total_files_scanned}[/bold] files ({len(result.ast_summaries)} Python AST maps) in [cyan]{target}[/cyan]\n")
    display_security_report(result.security_findings)

@app.command()
def generate(
    path: str = typer.Argument(".", help="Path to the target project directory."),
    url: Optional[str] = typer.Option(None, "--url", "-u", help="Live or localhost URL to capture UI screenshot."),
    images: Optional[str] = typer.Option(None, "--images", "-i", help="Folder path containing app UI screenshots."),
    output: str = typer.Option("README.md", "--output", "-o", help="Output filename for the generated README."),
    strict: bool = typer.Option(False, "--strict", help="Stop immediately if any security risks are detected."),
    deep: bool = typer.Option(False, "--deep", "-d", help="Use deep reasoning models with larger code context."),
    local: bool = typer.Option(False, "--local", "-l", help="Run 100% offline using a local Ollama model."),
    local_model: Optional[str] = typer.Option(None, "--local-model", help="Ollama model name (default: qwen2.5-coder:7b)."),
    update: bool = typer.Option(False, "--update", help="Preserve existing README notes and update only managed sections."),
) -> None:
    """Analyze codebase AST, run security check, inspect UI visuals, and generate verified README.md."""
    target = Path(path).resolve()
    if not target.exists() or not target.is_dir():
        console.print(f"[bold red]Error:[/bold red] Directory '{target}' does not exist.")
        raise typer.Exit(code=1)

    mode_label = "OFFLINE LOCAL (OLLAMA)" if local else ("DEEP REASONING" if deep else "FAST")
    console.print(
        Panel.fit(
            f"[bold cyan]RepoVision CLI[/bold cyan] [{mode_label}] ? Analyzing [bold]{target.name}[/bold]",
            border_style="cyan",
        )
    )
    with console.status("[bold cyan]1/4 Scanning codebase AST & running secret detection...[/bold cyan]"):
        scan_result = scan_repository(str(target))
    console.print(f"[green]?[/green] Indexed [bold]{scan_result.total_files_scanned}[/bold] source files ({len(scan_result.ast_summaries)} AST maps).")
    display_security_report(scan_result.security_findings)

    if strict and scan_result.security_findings:
        console.print("\n[bold red]Aborted (--strict mode):[/bold red] Resolve the security findings above first.")
        raise typer.Exit(code=1)

    pil_images = []
    image_paths: list[str] = []
    if url or images:
        with console.status("[bold cyan]2/4 Capturing & optimizing UI display visuals...[/bold cyan]"):
            try:
                pil_images, image_paths = collect_visuals(target, url=url, images_dir=images)
                console.print(f"[green]?[/green] Loaded [bold]{len(pil_images)}[/bold] UI screenshot(s) for vision analysis.")
            except Exception as exc:
                console.print(f"[yellow]? Warning:[/yellow] Could not capture UI visual ({exc}). Continuing with code only.")
    else:
        console.print("[dim]2/4 No --url or --images provided; skipping UI display capture.[/dim]")

    with console.status(f"[bold cyan]3/4 Generating README.md ({mode_label} mode)...[/bold cyan]"):
        try:
            readme_markdown = generate_readme_content(scan_result, pil_images, image_paths, deep=deep, local=local, local_model=local_model)
        except Exception as exc:
            console.print(f"\n[bold red]Generation Failed:[/bold red] {exc}")
            raise typer.Exit(code=1)

    # 4/4 Post-generation Zero-Hallucination Validation
    report = validate_readme(readme_markdown, scan_result)
    if report.hallucinated_files:
        console.print(f"[yellow]? Validator Warning:[/yellow] Unverified file references detected: {', '.join(report.hallucinated_files)}")
    else:
        console.print("[green]?[/green] 4/4 Hallucination check passed: all referenced files verified.")

    output_file = target / output
    if update and output_file.exists():
        final_content = merge_readme_sections(output_file.read_text(encoding="utf-8"), readme_markdown)
    else:
        final_content = readme_markdown.strip() + "\n"

    output_file.write_text(final_content, encoding="utf-8")
    console.print(
        Panel.fit(
            f"[bold green]? Success![/bold green] Generated [bold]{output_file}[/bold]",
            border_style="green",
        )
    )

if __name__ == "__main__":
    app()
