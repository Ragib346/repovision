from pathlib import Path
from repovision.scanner import extract_python_ast_summary, scan_repository
from repovision.security import scan_and_redact
from repovision.validator import END_MARKER, START_MARKER, merge_readme_sections, validate_readme

def test_ast_symbol_extraction():
    src = "import os\nclass Analyzer:\n    def run(self): pass\ndef helper(target: str, deep: bool = False): return target\n"
    summary = extract_python_ast_summary(src)
    assert "os" in summary and "class Analyzer(run)" in summary and "def helper(target, deep)" in summary

def test_secret_detection_and_redaction():
    leaky = 'GEMINI_API_KEY = "AIzaSyB9xK2mP7qL4wN8vR1tY6zC3fG5hJ0kM9X"'
    redacted, findings = scan_and_redact(leaky, "config.py")
    assert len(findings) == 1 and "AIzaSyB9xK" not in redacted and "***REDACTED***" in redacted

def test_scanner_and_hallucination_validator(tmp_path: Path):
    (tmp_path / "app.py").write_text("def main():\n    print('hi')\n", encoding="utf-8")
    scan = scan_repository(str(tmp_path))
    assert "app.py" in scan.all_rel_paths
    assert validate_readme("# Demo\nUses `app.py`.\n```mermaid\ngraph TD\nA-->B\n```", scan).hallucinated_files == []
    assert validate_readme("# Demo\nUses `fake.py`.\n```mermaid\ngraph TD\nA-->B\n```", scan).hallucinated_files == ["fake.py"]

def test_non_destructive_readme_merge():
    existing = "# Header\nManual note.\n\n<!-- repovision:start -->\nOld\n<!-- repovision:end -->\n\n## License\nMIT"
    merged = merge_readme_sections(existing, "New verified docs")
    assert "Manual note." in merged and "New verified docs" in merged and "Old" not in merged and "## License" in merged
    assert START_MARKER in merged and END_MARKER in merged
