import re
from dataclasses import dataclass, field
from typing import List, Set
from repovision.scanner import ScanResult

START_MARKER = "<!-- repovision:start -->"
END_MARKER = "<!-- repovision:end -->"

@dataclass
class ValidationReport:
    hallucinated_files: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

def validate_readme(markdown: str, scan: ScanResult) -> ValidationReport:
    """Verifies that file paths referenced in backticks actually exist in the repository."""
    known_names: Set[str] = {p.split("/")[-1].lower() for p in scan.all_rel_paths}
    known_paths: Set[str] = {p.lower() for p in scan.all_rel_paths}
    code_exts = (".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".toml", ".json", ".yml", ".yaml")

    referenced = set(re.findall(r"`([a-zA-Z0-9_./\\-]+\.[a-zA-Z0-9]+)`", markdown))
    hallucinated: List[str] = []
    for ref in sorted(referenced):
        norm = ref.replace("\\", "/").lstrip("./").lower()
        if not norm.endswith(code_exts) or norm in ("readme.md", ".env"):
            continue
        if norm not in known_paths and norm.split("/")[-1] not in known_names:
            hallucinated.append(ref)

    warnings = []
    if "```mermaid" not in markdown.lower():
        warnings.append("Missing Mermaid architecture diagram.")
    return ValidationReport(hallucinated_files=hallucinated, warnings=warnings)

def merge_readme_sections(existing_md: str, generated_md: str) -> str:
    """Updates only the RepoVision-managed block while preserving user-written notes."""
    wrapped = f"{START_MARKER}\n{generated_md.strip()}\n{END_MARKER}"
    if START_MARKER in existing_md and END_MARKER in existing_md:
        pattern = re.compile(f"{re.escape(START_MARKER)}.*?{re.escape(END_MARKER)}", re.DOTALL)
        return pattern.sub(wrapped, existing_md, count=1)
    return existing_md.rstrip() + "\n\n" + wrapped + "\n"
