"""Multi-language AST and symbol extractor for RepoVision.

Supports:
- Python (.py): Uses built-in `ast` for exact classes, functions, and FastAPI/Flask routes.
- JavaScript / TypeScript (.js, .jsx, .ts, .tsx, .mjs): Exports, classes, functions, Express/Next/Fastify routes.
- Go (.go): Structs, interfaces, exported/package functions, HTTP/Gin/Echo routes.
- Java (.java): Classes, interfaces, enums, records, methods, Spring annotations/routes.
- C / C++ (.c, .h, .cpp, .hpp, .cc): Structs, classes, and top-level function declarations.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


@dataclass
class FileSymbols:
    path: str
    language: str
    classes: List[str] = field(default_factory=list)
    functions: List[str] = field(default_factory=list)
    routes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "language": self.language,
            "classes": self.classes,
            "functions": self.functions,
            "routes": self.routes,
        }


EXTENSION_MAP: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
}


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def parse_python(source: str, path: str) -> FileSymbols:
    symbols = FileSymbols(path=path, language="python")
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return symbols

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            symbols.classes.append(node.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.functions.append(node.name)
            for decorator in node.decorator_list:
                if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                    method = decorator.func.attr.upper()
                    if method in {"GET", "POST", "PUT", "DELETE", "PATCH", "ROUTE"}:
                        if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
                            symbols.routes.append(f"{method} {decorator.args[0].value}")

    symbols.classes = _dedupe(symbols.classes)
    symbols.functions = _dedupe(symbols.functions)
    symbols.routes = _dedupe(symbols.routes)
    return symbols


def parse_js_ts(source: str, path: str, language: str) -> FileSymbols:
    symbols = FileSymbols(path=path, language=language)

    class_pattern = re.compile(r"\b(?:export\s+(?:default\s+)?)?(?:class|interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)")
    func_pattern = re.compile(
        r"\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    )
    arrow_pattern = re.compile(
        r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>"
    )
    route_pattern = re.compile(
        r"\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|use)\s*\(\s*['\"`]([^'\"`]+)['\"`]",
        re.IGNORECASE,
    )

    symbols.classes = _dedupe(class_pattern.findall(source))
    symbols.functions = _dedupe(func_pattern.findall(source) + arrow_pattern.findall(source))
    symbols.routes = _dedupe([f"{m.upper()} {route}" for m, route in route_pattern.findall(source)])
    return symbols


def parse_go(source: str, path: str) -> FileSymbols:
    symbols = FileSymbols(path=path, language="go")

    type_pattern = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b")
    func_pattern = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    route_pattern = re.compile(
        r"\b(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH)\s*\(\s*['\"]([^'\"]+)['\"]"
    )

    symbols.classes = _dedupe(type_pattern.findall(source))
    symbols.functions = _dedupe(func_pattern.findall(source))
    symbols.routes = _dedupe(route_pattern.findall(source))
    return symbols


def parse_java(source: str, path: str) -> FileSymbols:
    symbols = FileSymbols(path=path, language="java")

    type_pattern = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)")
    method_pattern = re.compile(
        r"\b(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?[A-Za-z0-9_<>,\[\]]+\s+([a-zA-Z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{"
    )
    route_pattern = re.compile(
        r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"
    )

    symbols.classes = _dedupe(type_pattern.findall(source))
    methods = [m for m in method_pattern.findall(source) if m not in symbols.classes]
    symbols.functions = _dedupe(methods)
    symbols.routes = _dedupe([f"{ann.replace('Mapping', '').upper()} {r}" for ann, r in route_pattern.findall(source)])
    return symbols


def parse_c_cpp(source: str, path: str, language: str) -> FileSymbols:
    symbols = FileSymbols(path=path, language=language)

    type_pattern = re.compile(r"\b(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::|\{)")
    func_pattern = re.compile(
        r"^[ \t]*(?:static\s+|inline\s+|virtual\s+|extern\s+)*[A-Za-z_][A-Za-z0-9_:*&\s<>]*\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{",
        re.MULTILINE,
    )
    excluded = {"if", "for", "while", "switch", "catch", "sizeof", "return"}

    symbols.classes = _dedupe(type_pattern.findall(source))
    funcs = [f for f in func_pattern.findall(source) if f not in excluded and f not in symbols.classes]
    symbols.functions = _dedupe(funcs)
    return symbols


def extract_symbols_from_source(source: str, file_path: str | Path) -> FileSymbols:
    path_obj = Path(file_path)
    ext = path_obj.suffix.lower()
    language = EXTENSION_MAP.get(ext, "unknown")
    path_str = str(path_obj)

    if language == "python":
        return parse_python(source, path_str)
    if language in {"javascript", "typescript"}:
        return parse_js_ts(source, path_str, language)
    if language == "go":
        return parse_go(source, path_str)
    if language == "java":
        return parse_java(source, path_str)
    if language in {"c", "cpp"}:
        return parse_c_cpp(source, path_str, language)

    return FileSymbols(path=path_str, language=language)


def extract_symbols_from_file(file_path: str | Path) -> FileSymbols:
    path_obj = Path(file_path)
    try:
        source = path_obj.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return FileSymbols(path=str(path_obj), language="unknown")
    return extract_symbols_from_source(source, path_obj)