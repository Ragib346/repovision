from pathlib import Path

Path("repovision").mkdir(exist_ok=True)
Path("repovision/__init__.py").touch(exist_ok=True)

FILES = {
    "repovision/security.py": r'''import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple


@dataclass
class SecurityFinding:
    file_path: str
    line_number: int
    secret_type: str
    snippet: str


SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("Google / Gemini API Key", re.compile(r"(?:AIza[0-9A-Za-z\-_]{35}|AQ\.[0-9A-Za-z\-_]{30,})")),
    ("OpenAI API Key", re.compile(r"sk-(?:proj-)?[a-zA-Z0-9\-_]{20,}")),
    ("GitHub Token", re.compile(r"(?:ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{22,})")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    (
        "Database Connection URI with Password",
        re.compile(r"(?i)(?:mongodb\+srv|postgres|postgresql|mysql)://[^:\s]+:[^@\s]+@[^\s\"']+"),
    ),
    (
        "Hardcoded Secret / Password / Token",
        re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|app_secret|password|passwd|access_token|auth_token|db_password)\b\s*[:=]\s*["']([^"'\s]{8,})["']"""
        ),
    ),
]

PLACEHOLDER_HINTS = (
    "your_",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "dummy",
    "test",
    "sample",
    "xxx",
    "***",
    "<your",
)

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
}


def is_placeholder(value: str) -> bool:
    lower_val = value.lower()
    return any(hint in lower_val for hint in PLACEHOLDER_HINTS)


def check_sensitive_files(root_dir: Path, all_files: List[Path]) -> List[SecurityFinding]:
    """Check if sensitive credential files exist directly in the project."""
    findings: List[SecurityFinding] = []
    for file_path in all_files:
        if file_path.name.lower() in SENSITIVE_FILENAMES or file_path.suffix.lower() in {".pem", ".key", ".p12"}:
            rel_path = str(file_path.relative_to(root_dir))
            findings.append(
                SecurityFinding(
                    file_path=rel_path,
                    line_number=0,
                    secret_type="Exposed Sensitive File",
                    snippet=f"Sensitive file '{file_path.name}' found in repository",
                )
            )
    return findings


def scan_and_redact(content: str, rel_path: str) -> Tuple[str, List[SecurityFinding]]:
    """
    Scans file text for exposed API keys, passwords, or tokens.
    Returns (redacted_content, list_of_findings) so real secrets are never sent to AI.
    """
    findings: List[SecurityFinding] = []
    redacted_lines: List[str] = []

    for line_num, line in enumerate(content.splitlines(), start=1):
        modified_line = line
        for secret_type, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_text = match.group(0)
                captured_secret = match.group(1) if match.lastindex else matched_text

                if is_placeholder(captured_secret):
                    continue

                masked = (
                    captured_secret[:4] + "***REDACTED***"
                    if len(captured_secret) > 6
                    else "***REDACTED***"
                )
                findings.append(
                    SecurityFinding(
                        file_path=rel_path,
                        line_number=line_num,
                        secret_type=secret_type,
                        snippet=masked,
                    )
                )
                modified_line = modified_line.replace(captured_secret, "***REDACTED***")

        redacted_lines.append(modified_line)

    return "\n".join(redacted_lines), findings
''',
    "repovision/scanner.py": r'''from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set

from repovision.security import SecurityFinding, check_sensitive_files, scan_and_redact

IGNORED_DIRS: Set[str] = {
    ".git",
    "venv",
    ".venv",
    "env",
    "node_modules",
    "__pycache__",
    ".next",
    ".nuxt",
    "dist",
    "build",
    ".idea",
    ".vscode",
    ".repovision_temp",
    "target",
    "bin",
    "obj",
    "coverage",
    ".pytest_cache",
}

ALLOWED_EXTENSIONS: Set[str] = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".html", ".css", ".scss",
    ".java", ".c", ".cpp", ".h", ".cs",
    ".go", ".rs", ".php", ".rb", ".dart", ".kt", ".swift",
    ".sql", ".sh", ".bat", ".ps1",
    ".json", ".toml", ".yaml", ".yml", ".xml", ".md",
}

IGNORED_FILES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
}

PRIORITY_FILENAMES: Set[str] = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "composer.json",
    "dockerfile",
    "docker-compose.yml",
    "main.py",
    "app.py",
    "manage.py",
    "index.js",
    "index.ts",
    "server.js",
    "app.jsx",
    "app.tsx",
    "main.dart",
    "program.cs",
}

MAX_FILE_CHARS = 6000
MAX_TOTAL_CHARS = 45000


@dataclass
class ScanResult:
    project_name: str
    directory_tree: str
    files_content: Dict[str, str] = field(default_factory=dict)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    total_files_scanned: int = 0


def build_directory_tree(root_dir: Path, max_depth: int = 3) -> str:
    """Builds a clean ASCII directory tree of the project."""
    lines: List[str] = [f"{root_dir.name}/"]

    def _walk(current_path: Path, prefix: str, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            entries = sorted(
                [p for p in current_path.iterdir() if p.name not in IGNORED_DIRS],
                key=lambda p: (not p.is_dir(), p.name.lower()),
            )
        except PermissionError:
            return

        for idx, entry in enumerate(entries[:40]):
            connector = "└── " if idx == len(entries[:40]) - 1 else "├── "
            display_name = f"{entry.name}/" if entry.is_dir() else entry.name
            lines.append(f"{prefix}{connector}{display_name}")
            if entry.is_dir():
                extension = "    " if idx == len(entries[:40]) - 1 else "│   "
                _walk(entry, prefix + extension, depth + 1)

    _walk(root_dir, "", 1)
    return "\n".join(lines)


def collect_project_files(root_dir: Path) -> List[Path]:
    """Collects all valid files in the project while skipping ignored directories."""
    collected: List[Path] = []

    def _traverse(current: Path) -> None:
        try:
            for item in current.iterdir():
                if item.is_dir():
                    if item.name not in IGNORED_DIRS:
                        _traverse(item)
                elif item.is_file():
                    collected.append(item)
        except PermissionError:
            pass

    _traverse(root_dir)
    return collected


def scan_repository(target_path: str = ".") -> ScanResult:
    """
    Scans the target repository, checks for security risks, redacts secrets,
    and extracts key source & config files within safe token/memory limits.
    """
    root_dir = Path(target_path).resolve()
    all_files = collect_project_files(root_dir)

    security_findings: List[SecurityFinding] = check_sensitive_files(root_dir, all_files)

    code_files = [
        f
        for f in all_files
        if f.suffix.lower() in ALLOWED_EXTENSIONS and f.name not in IGNORED_FILES
    ]
    code_files.sort(key=lambda f: (f.name.lower() not in PRIORITY_FILENAMES, len(f.parts), f.name.lower()))

    files_content: Dict[str, str] = {}
    total_chars = 0

    for file_path in code_files:
        if total_chars >= MAX_TOTAL_CHARS:
            break

        rel_path = str(file_path.relative_to(root_dir))
        try:
            raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        if not raw_text.strip():
            continue

        redacted_text, file_findings = scan_and_redact(raw_text, rel_path)
        security_findings.extend(file_findings)

        if len(redacted_text) > MAX_FILE_CHARS:
            redacted_text = redacted_text[:MAX_FILE_CHARS] + "\n... [TRUNCATED] ..."

        files_content[rel_path] = redacted_text
        total_chars += len(redacted_text)

    tree = build_directory_tree(root_dir)

    return ScanResult(
        project_name=root_dir.name,
        directory_tree=tree,
        files_content=files_content,
        security_findings=security_findings,
        total_files_scanned=len(files_content),
    )
''',
    "repovision/vision.py": r'''from pathlib import Path
from typing import List, Optional, Tuple

from PIL import Image
from playwright.sync_api import sync_playwright

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}


def optimize_image(img_path: Path, max_size: Tuple[int, int] = (1280, 1280)) -> Image.Image:
    """Loads an image, converts to RGB, and resizes it to keep RAM & API usage low."""
    with Image.open(img_path) as img:
        rgb_img = img.convert("RGB")
        rgb_img.thumbnail(max_size, Image.Resampling.LANCZOS)
        return rgb_img.copy()


def capture_url_screenshot(url: str, save_dir: Path) -> Optional[Path]:
    """Captures a screenshot of a live or localhost web page using headless Chromium."""
    save_dir.mkdir(parents=True, exist_ok=True)
    output_path = save_dir / "preview.png"

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            page.goto(url, wait_until="networkidle", timeout=20000)
            page.wait_for_timeout(1000)
            page.screenshot(path=str(output_path), full_page=False)
            return output_path
        finally:
            browser.close()


def collect_visuals(
    root_dir: Path,
    url: Optional[str] = None,
    images_dir: Optional[str] = None,
) -> Tuple[List[Image.Image], List[str]]:
    """
    Collects and optimizes UI screenshots from either a web URL or a local images folder.
    Returns (list_of_PIL_images, list_of_relative_image_paths_for_README).
    """
    pil_images: List[Image.Image] = []
    rel_paths: List[str] = []

    if url:
        assets_dir = root_dir / "assets"
        captured_path = capture_url_screenshot(url, assets_dir)
        if captured_path and captured_path.exists():
            pil_images.append(optimize_image(captured_path))
            rel_paths.append(captured_path.relative_to(root_dir).as_posix())

    if images_dir:
        folder = Path(images_dir)
        if not folder.is_absolute():
            folder = (root_dir / folder).resolve()

        if folder.exists() and folder.is_dir():
            img_files = sorted(
                [f for f in folder.iterdir() if f.is_file() and f.suffix.lower() in IMAGE_EXTENSIONS]
            )[:3]

            for img_file in img_files:
                pil_images.append(optimize_image(img_file))
                try:
                    rel_paths.append(img_file.relative_to(root_dir).as_posix())
                except ValueError:
                    rel_paths.append(img_file.name)

    return pil_images, rel_paths
''',
    "repovision/generator.py": r'''import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from google import genai
from PIL import Image

from repovision.scanner import ScanResult

TOOL_ROOT_ENV = Path(__file__).resolve().parent.parent / ".env"
load_dotenv()
if TOOL_ROOT_ENV.exists():
    load_dotenv(dotenv_path=TOOL_ROOT_ENV, override=False)

CANDIDATE_MODELS = [
    "gemini-2.5-flash",
    "gemini-4-hydrogen",
    "gemini-2.0-flash",
]


def build_prompt(scan_result: ScanResult, image_paths: List[str]) -> str:
    """Constructs a structured engineering prompt for Gemini."""
    bt = "`" * 3
    code_sections = []
    for rel_path, content in scan_result.files_content.items():
        code_sections.append(f"### File: `{rel_path}`\n{bt}\n{content}\n{bt}")

    joined_code = "\n\n".join(code_sections)

    visual_instruction = ""
    if image_paths:
        formatted_imgs = "\n".join([f"- `![App Screenshot]({p})`" for p in image_paths])
        visual_instruction = f"""
UI SCREENSHOTS PROVIDED:
You have been provided with actual UI screenshot(s) of this application.
1. Analyze the visual layout, UI components, color scheme, and user flow visible in the screenshot(s), and describe those real UI features accurately in the README.
2. Include a `## Screenshots` / `## Preview` section embedding these exact relative image path(s):
{formatted_imgs}
"""

    return f"""You are a Senior Software Engineer and Technical Writer.
Analyze the following project codebase (and UI screenshots, if provided) and write a clean, accurate, and professional `README.md` file in Markdown format.

STRICT RULES:
- Base everything strictly on the actual code and screenshots provided. Do NOT hallucinate features, commands, or dependencies that do not exist in the codebase.
- Use clear, direct, natural engineering language (avoid buzzwords like "revolutionary", "cutting-edge", or "delve").
- Include these sections where relevant:
  1. **Project Title & Concise Overview** (what the project actually does)
  2. **Key Features** (bullet points derived directly from the code & UI)
  3. **Tech Stack** (detected languages, frameworks, and libraries)
  4. **Project Structure** (clean tree based on the directory layout)
  5. **Architecture / Workflow Diagram** (include a valid `mermaid` flowchart block illustrating how the modules/components interact)
  6. **Installation & Usage** (accurate setup and run commands based on the project files)
{visual_instruction}
- Output ONLY raw Markdown content for `README.md` (do not wrap the entire output inside {bt}markdown fences).

---
PROJECT NAME: {scan_result.project_name}

DIRECTORY TREE:
{bt}text
{scan_result.directory_tree}
{bt}

SOURCE CODE FILES:
{joined_code}
"""


def generate_readme_content(scan_result: ScanResult, images: List[Image.Image], image_paths: List[str]) -> str:
    """Sends scanned codebase and optional UI screenshots to Gemini and returns README markdown."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or "your_gemini" in api_key or "..." in api_key:
        raise RuntimeError(
            "GEMINI_API_KEY not found or not configured. Please add your valid key to D:\\repovision\\.env"
        )

    client = genai.Client(api_key=api_key)
    prompt = build_prompt(scan_result, image_paths)

    contents: List[object] = [prompt]
    if images:
        contents.extend(images)

    custom_model = os.getenv("GEMINI_MODEL")
    models_to_try = [custom_model] + CANDIDATE_MODELS if custom_model else CANDIDATE_MODELS

    last_error: Exception | None = None
    for model_name in models_to_try:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=contents,
            )
            if response.text:
                bt = "`" * 3
                text = response.text.strip()
                if text.startswith(f"{bt}markdown"):
                    text = text[len(f"{bt}markdown"):].strip()
                if text.endswith(bt):
                    text = text[:-3].strip()
                return text
        except Exception as exc:
            last_error = exc
            continue

    raise RuntimeError(f"Failed to generate README with Gemini API. Last error: {last_error}")
''',
    "repovision/main.py": r'''from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from repovision.generator import generate_readme_content
from repovision.scanner import scan_repository
from repovision.security import SecurityFinding
from repovision.vision import collect_visuals

app = typer.Typer(
    name="repovision",
    help="AI & Cybersecurity-powered CLI tool that analyzes code and UI display to generate README.md files.",
    add_completion=False,
)
console = Console()


def display_security_report(findings: list[SecurityFinding]) -> None:
    """Renders a formatted Rich security table if secrets or sensitive files are found."""
    if not findings:
        console.print("[bold green]✔ Security Check Passed:[/bold green] No exposed API keys or hardcoded secrets found.")
        return

    table = Table(title="⚠ Security Risks Detected (Redacted Before AI Processing)", border_style="red")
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
    """Run a standalone cybersecurity secret scan on a project directory."""
    target = Path(path).resolve()
    if not target.exists() or not target.is_dir():
        console.print(f"[bold red]Error:[/bold red] Directory '{target}' does not exist.")
        raise typer.Exit(code=1)

    with console.status(f"[bold cyan]Scanning '{target.name}' for exposed secrets...[/bold cyan]"):
        result = scan_repository(str(target))

    console.print(f"\nScanned [bold]{result.total_files_scanned}[/bold] code/config files in [cyan]{target}[/cyan]\n")
    display_security_report(result.security_findings)


@app.command()
def generate(
    path: str = typer.Argument(".", help="Path to the target project directory."),
    url: Optional[str] = typer.Option(
        None, "--url", "-u", help="Live or localhost URL (e.g., http://localhost:3000) to capture UI screenshot."
    ),
    images: Optional[str] = typer.Option(
        None, "--images", "-i", help="Folder path containing app UI screenshots (for mobile/desktop apps)."
    ),
    output: str = typer.Option("README.md", "--output", "-o", help="Output filename for the generated README."),
    strict: bool = typer.Option(
        False, "--strict", help="Stop immediately if any security risks/secrets are detected."
    ),
) -> None:
    """Analyze codebase, run security check, inspect UI visuals, and generate README.md."""
    target = Path(path).resolve()
    if not target.exists() or not target.is_dir():
        console.print(f"[bold red]Error:[/bold red] Directory '{target}' does not exist.")
        raise typer.Exit(code=1)

    console.print(
        Panel.fit(
            f"[bold cyan]RepoVision CLI[/bold cyan] — Analyzing [bold]{target.name}[/bold]",
            border_style="cyan",
        )
    )

    with console.status("[bold cyan]1/3 Scanning codebase & running secret detection...[/bold cyan]"):
        scan_result = scan_repository(str(target))

    console.print(f"[green]✔[/green] Indexed [bold]{scan_result.total_files_scanned}[/bold] source files.")
    display_security_report(scan_result.security_findings)

    if strict and scan_result.security_findings:
        console.print("\n[bold red]Aborted (--strict mode):[/bold red] Resolve the security findings above first.")
        raise typer.Exit(code=1)

    pil_images = []
    image_paths: list[str] = []
    if url or images:
        with console.status("[bold cyan]2/3 Capturing & optimizing UI display visuals...[/bold cyan]"):
            try:
                pil_images, image_paths = collect_visuals(target, url=url, images_dir=images)
                console.print(f"[green]✔[/green] Loaded [bold]{len(pil_images)}[/bold] UI screenshot(s) for vision analysis.")
            except Exception as exc:
                console.print(f"[yellow]⚠ Warning:[/yellow] Could not capture UI visual ({exc}). Continuing with code only.")
    else:
        console.print("[dim]2/3 No --url or --images provided; skipping UI display capture.[/dim]")

    with console.status("[bold cyan]3/3 Generating README.md with Gemini AI...[/bold cyan]"):
        try:
            readme_markdown = generate_readme_content(scan_result, pil_images, image_paths)
        except Exception as exc:
            console.print(f"\n[bold red]Generation Failed:[/bold red] {exc}")
            raise typer.Exit(code=1)

    output_file = target / output
    output_file.write_text(readme_markdown + "\n", encoding="utf-8")

    console.print(
        Panel.fit(
            f"[bold green]✔ Success![/bold green] Generated [bold]{output_file}[/bold]",
            border_style="green",
        )
    )


if __name__ == "__main__":
    app()
''',
    "pyproject.toml": r'''[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"

[project]
name = "repovision"
version = "0.1.0"
description = "AI-powered CLI tool that analyzes codebase, security risks, and UI display to generate professional README.md files."
readme = "README.md"
requires-python = ">=3.10"
dependencies = [
    "typer",
    "rich",
    "google-genai",
    "playwright",
    "pillow",
    "python-dotenv",
]

[project.scripts]
repovision = "repovision.main:app"
''',
    "README.md": "# RepoVision\n",
    ".gitignore": r'''venv/
.env
__pycache__/
*.pyc
*.egg-info/
dist/
build/
.repovision_temp/
setup.py
''',
    ".env.example": "GEMINI_API_KEY=your_gemini_api_key_here\n",
}

for filepath, content in FILES.items():
    Path(filepath).write_text(content, encoding="utf-8")

print("ALL FILES CREATED SUCCESSFULLY!")