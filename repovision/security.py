import re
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
