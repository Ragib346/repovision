import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set

from repovision.parsers import EXTENSION_MAP, extract_symbols_from_source
from repovision.security import SecurityFinding, check_sensitive_files, scan_and_redact

IGNORED_DIRS: Set[str] = {
    ".git", "venv", ".venv", "env", "node_modules", "__pycache__",
    ".next", ".nuxt", "dist", "build", ".idea", ".vscode",
    ".repovision_temp", "target", "bin", "obj", "coverage", ".pytest_cache",
}
ALLOWED_EXTENSIONS: Set[str] = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".html", ".css", ".scss",
    ".java", ".c", ".cpp", ".cc", ".h", ".hpp", ".cs", ".go", ".rs", ".php", ".rb",
    ".dart", ".kt", ".swift", ".sql", ".sh", ".bat", ".ps1",
    ".json", ".toml", ".yaml", ".yml", ".xml", ".md",
}
IGNORED_FILES: Set[str] = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Cargo.lock", "composer.lock",
}
PRIORITY_FILENAMES: Set[str] = {
    "package.json", "requirements.txt", "pyproject.toml", "cargo.toml",
    "go.mod", "pom.xml", "build.gradle", "composer.json", "dockerfile",
    "docker-compose.yml", "main.py", "app.py", "cli.py", "manage.py",
    "index.js", "index.ts", "server.js", "app.jsx", "app.tsx",
}
MAX_FILE_CHARS = 9000
MAX_TOTAL_CHARS = 65000


@dataclass
class ScanResult:
    project_name: str
    directory_tree: str
    files_content: Dict[str, str] = field(default_factory=dict)
    ast_summaries: Dict[str, str] = field(default_factory=dict)
    all_rel_paths: Set[str] = field(default_factory=set)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    total_files_scanned: int = 0


def extract_python_ast_summary(source: str) -> str:
    """Extracts imports, classes, and function signatures using Python AST."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ""
    imports, classes, funcs = [], [], []
    for node in tree.body:
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
        elif isinstance(node, ast.ClassDef):
            methods = [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            classes.append(f"class {node.name}({', '.join(methods[:8])})")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [a.arg for a in node.args.args]
            funcs.append(f"def {node.name}({', '.join(args)})")
    parts = []
    if imports:
        parts.append("Imports: " + ", ".join(dict.fromkeys(imports)))
    if classes:
        parts.append("Classes: " + "; ".join(classes))
    if funcs:
        parts.append("Functions: " + "; ".join(funcs))
    return " | ".join(parts)


def extract_multilang_summary(source: str, rel_path: str) -> str:
    """Extracts classes, functions, and API routes for non-Python languages."""
    symbols = extract_symbols_from_source(source, rel_path)
    parts = []
    if symbols.classes:
        parts.append("Types/Classes: " + ", ".join(symbols.classes[:12]))
    if symbols.functions:
        parts.append("Functions: " + ", ".join(symbols.functions[:15]))
    if symbols.routes:
        parts.append("Routes: " + ", ".join(symbols.routes[:12]))
    if not parts:
        return ""
    return f"[{symbols.language.upper()}] " + " | ".join(parts)


def build_directory_tree(root_dir: Path, max_depth: int = 3) -> str:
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
        limited = entries[:40]
        for idx, entry in enumerate(limited):
            is_last = idx == len(limited) - 1
            connector = "└── " if is_last else "├── "
            display_name = f"{entry.name}/" if entry.is_dir() else entry.name
            lines.append(f"{prefix}{connector}{display_name}")
            if entry.is_dir():
                extension = "    " if is_last else "│   "
                _walk(entry, prefix + extension, depth + 1)

    _walk(root_dir, "", 1)
    return "\n".join(lines)


def collect_project_files(root_dir: Path) -> List[Path]:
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
    root_dir = Path(target_path).resolve()
    all_files = collect_project_files(root_dir)
    all_rel_paths = {f.relative_to(root_dir).as_posix() for f in all_files}
    security_findings: List[SecurityFinding] = check_sensitive_files(root_dir, all_files)

    code_files = [
        f for f in all_files
        if f.suffix.lower() in ALLOWED_EXTENSIONS and f.name not in IGNORED_FILES
    ]
    code_files.sort(key=lambda f: (f.name.lower() not in PRIORITY_FILENAMES, len(f.parts), f.name.lower()))

    files_content: Dict[str, str] = {}
    ast_summaries: Dict[str, str] = {}
    total_chars = 0

    for file_path in code_files:
        rel_path = file_path.relative_to(root_dir).as_posix()
        try:
            raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if not raw_text.strip():
            continue

        redacted_text, file_findings = scan_and_redact(raw_text, rel_path)
        security_findings.extend(file_findings)

        ext = file_path.suffix.lower()
        if ext == ".py":
            summary = extract_python_ast_summary(redacted_text)
            if summary:
                ast_summaries[rel_path] = summary
        elif ext in EXTENSION_MAP:
            summary = extract_multilang_summary(redacted_text, rel_path)
            if summary:
                ast_summaries[rel_path] = summary

        if total_chars < MAX_TOTAL_CHARS:
            if len(redacted_text) > MAX_FILE_CHARS:
                ast_header = f"# AST SYMBOL MAP: {ast_summaries[rel_path]}\n" if rel_path in ast_summaries else ""
                redacted_text = ast_header + redacted_text[:MAX_FILE_CHARS] + "\n... [TRUNCATED] ..."
            files_content[rel_path] = redacted_text
            total_chars += len(redacted_text)

    return ScanResult(
        project_name=root_dir.name,
        directory_tree=build_directory_tree(root_dir),
        files_content=files_content,
        ast_summaries=ast_summaries,
        all_rel_paths=all_rel_paths,
        security_findings=security_findings,
        total_files_scanned=len(files_content),
    )