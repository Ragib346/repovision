import base64, io, os, queue, re, threading, time
from pathlib import Path
from typing import Callable, List, Optional, Tuple
import httpx
from dotenv import load_dotenv
from google import genai
from google.genai import types
from PIL import Image
from rich.console import Console
from repovision.scanner import ScanResult

console = Console()
ROOT_ENV = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ROOT_ENV if ROOT_ENV.exists() else None, override=True)

FAST_GEMINI = ["gemini-3.5-flash-lite", "gemini-3.8-flash"]
DEEP_GEMINI = ["gemini-3.8-flash", "gemini-3.5-flash-lite"]

FAST_COMPAT = [
    ("GitHub Models", "https://models.github.ai/inference", "GITHUB_TOKEN", "openai/gpt-4o-mini", True),
    ("GitHub Models", "https://models.github.ai/inference", "GITHUB_TOKEN", "deepseek/DeepSeek-V3-0324", False),
    ("Cerebras", "https://api.cerebras.ai/v1", "CEREBRAS_API_KEY", "qwen-3-32b", False),
    ("Zhipu AI", "https://open.bigmodel.cn/api/paas/v4", "ZHIPU_API_KEY", "glm-4-flash", False),
    ("Groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "meta-llama/llama-4-scout-17b-16e-instruct", True),
    ("OpenRouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "openrouter/free", True),
]
DEEP_COMPAT = [
    ("GitHub Models", "https://models.github.ai/inference", "GITHUB_TOKEN", "deepseek/DeepSeek-R1", False),
    ("GitHub Models", "https://models.github.ai/inference", "GITHUB_TOKEN", "openai/gpt-4o", True),
    ("Cerebras", "https://api.cerebras.ai/v1", "CEREBRAS_API_KEY", "qwen-3-32b", False),
    ("Zhipu AI", "https://open.bigmodel.cn/api/paas/v4", "ZHIPU_API_KEY", "glm-4-plus", False),
    ("OpenRouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "openrouter/free", True),
]
PRIORITY = ("readme.md", "pyproject.toml", "requirements.txt", "package.json", "main.py", "app.py", "cli.py")


def _valid(k: Optional[str]) -> bool:
    v = (k or "").strip().lower()
    return bool(v) and not any(x in v for x in ("your_", "placeholder", "..."))


def _clean(raw: str) -> str:
    bt = "`" * 3
    t = re.sub(r"<think>.*?</think>\s*", "", raw, flags=re.DOTALL).strip()
    if t.startswith(f"{bt}markdown"):
        t = t[len(f"{bt}markdown"):].strip()
    return t[:-3].strip() if t.endswith(bt) else t


def _img_url(img: Image.Image) -> str:
    im = img.copy()
    if im.width > 1280:
        im = im.resize((1280, int(im.height * 1280 / im.width)), Image.Resampling.LANCZOS)
    if im.mode in ("RGBA", "P"):
        im = im.convert("RGB")
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=85, optimize=True)
    return f"data:image/jpeg;base64,{base64.b64encode(buf.getvalue()).decode()}"


def build_prompt(scan: ScanResult, image_paths: List[str], deep: bool = False) -> str:
    bt = "`" * 3
    max_f, max_t = (16000, 85000) if deep else (8000, 36000)
    files = sorted(scan.files_content.items(), key=lambda x: (0 if Path(x[0]).name.lower() in PRIORITY else 1, x[0]))
    secs, tot = [], 0
    for p, c in files:
        if tot >= max_t:
            break
        s = c if len(c) <= max_f else c[:max_f] + "\n# ... [truncated]"
        secs.append(f"### File: `{p}`\n{bt}\n{s}\n{bt}")
        tot += len(s)
    vis = ("\nUI SCREENSHOTS: Describe UI components objectively and add `## Preview` with:\n" + "\n".join(f"![Preview]({p})" for p in image_paths) + "\n") if image_paths else ""
    return (
        f"Write a production `README.md` for `{scan.project_name}` (style: `ruff`/`httpx`). "
        "Rules: no AI cliches (delve, streamline, robust, seamless, leverage, comprehensive, elevate); no emojis; "
        "sentence 1 states concretely what the tool does; cite real files, CLI flags, functions, env vars; include a `mermaid` module flowchart. "
        f"Sections: `# {scan.project_name}`, `## Features`, `## Architecture`, `## Project Structure`, `## Setup & Usage`.{vis}\n"
        f"Output ONLY raw Markdown (no outer {bt}markdown fences).\n\n"
        f"TREE:\n{bt}text\n{scan.directory_tree}\n{bt}\n\nCODE:\n" + "\n\n".join(secs)
    )


def _call_gemini(key: str, model: str, prompt: str, imgs: List[Image.Image], deep: bool) -> Tuple[str, str, str, float]:
    client = genai.Client(api_key=key, http_options=types.HttpOptions(timeout=35_000))
    contents: List[object] = [prompt, *imgs] if imgs else [prompt]
    cfg = types.GenerateContentConfig(temperature=0.25)
    t0 = time.perf_counter()
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        try:
            resp = client.models.generate_content(model=model, contents=contents, config=cfg)
            if not resp.text:
                raise ValueError("Empty Gemini response")
            return "Google Gemini", model, _clean(resp.text), time.perf_counter() - t0
        except Exception as exc:
            last_exc = exc
            msg = str(exc)
            if attempt == 0 and any(code in msg for code in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")):
                time.sleep(1.5)
                continue
            raise
    raise last_exc or RuntimeError("Gemini failed")


def _call_compat(prov: str, url: str, key: str, mid: str, content: object, timeout: float) -> Tuple[str, str, str, float]:
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    if "openrouter.ai" in url:
        headers.update({"HTTP-Referer": "https://github.com/repovision-cli", "X-Title": "RepoVision CLI"})
    t0 = time.perf_counter()
    r = httpx.post(
        f"{url}/chat/completions",
        headers=headers,
        json={"model": mid, "messages": [{"role": "user", "content": content}], "temperature": 0.25},
        timeout=httpx.Timeout(connect=5.0, read=timeout, write=10.0, pool=5.0),
    )
    r.raise_for_status()
    if not r.text.strip():
        raise ValueError(f"HTTP {r.status_code}: empty response body")
    text = r.json()["choices"][0]["message"]["content"]
    if not text:
        raise ValueError("Empty content")
    return prov, mid, _clean(text), time.perf_counter() - t0


def _generate_local_ollama(prompt: str, model_override: Optional[str] = None) -> str:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    model = model_override or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
    console.print(f"[dim]? Running offline local inference via Ollama ({model} @ {base_url})[/dim]")
    try:
        _, mid, md, elapsed = _call_compat("Ollama (Local)", base_url, "ollama", model, prompt, timeout=180.0)
        console.print(f"[dim]? Completed [local]: Ollama ({mid}) in {elapsed:.1f}s[/dim]")
        return md
    except httpx.ConnectError as exc:
        raise RuntimeError(f"Ollama server not running at {base_url}. Run `ollama serve` first.") from exc


def generate_readme_content(scan_result: ScanResult, images: List[Image.Image], image_paths: List[str], deep: bool = False, local: bool = False, local_model: Optional[str] = None) -> str:
    prompt = build_prompt(scan_result, image_paths, deep=deep)
    if local:
        return _generate_local_ollama(prompt, model_override=local_model)
    mode, timeout, has_img = ("deep", 95.0, bool(images)) if deep else ("fast", 60.0, bool(images))
    cands: List[Tuple[int, str, Callable[[], Tuple[str, str, str, float]]]] = []

    g_key = os.getenv("GEMINI_API_KEY", "").strip()
    if _valid(g_key) and g_key.startswith("AIza"):
        custom = os.getenv("GEMINI_MODEL")
        models = list(dict.fromkeys(([custom] if custom else []) + (DEEP_GEMINI if deep else FAST_GEMINI)))
        for i, gm in enumerate(models):
            cands.append((i * 2, f"Gemini:{gm}", lambda m=gm: _call_gemini(g_key, m, prompt, images, deep)))

    provs = DEEP_COMPAT if deep else FAST_COMPAT
    img_payload = [{"type": "text", "text": prompt}, *[{"type": "image_url", "image_url": {"url": _img_url(im)}} for im in images]] if images else None
    for i, (prov, url, env_k, mid, vis) in enumerate(provs):
        key = os.getenv(env_k, "").strip()
        if not _valid(key):
            continue
        payload: object = img_payload if (img_payload and vis) else prompt
        cands.append((i * 2 + 1 + (100 if has_img and not vis else 0), f"{prov}:{mid}", lambda p=prov, u=url, k=key, m=mid, c=payload: _call_compat(p, u, k, m, c, timeout)))

    if not cands:
        raise RuntimeError("No valid API key found in D:\repovision\.env.")

    cands.sort(key=lambda x: x[0])
    racers = [(lbl, fn) for _, lbl, fn in cands]
    errors: List[str] = []
    step = 3

    for i in range(0, len(racers), step):
        batch = racers[i : i + step]
        labels = ", ".join(x[0] for x in batch)
        console.print(f"[dim]? Racing [{mode}]: {labels}[/dim]")
        q: queue.Queue[Tuple[bool, object]] = queue.Queue()

        def _run(lbl: str, fn: Callable[[], Tuple[str, str, str, float]]) -> None:
            try:
                q.put((True, fn()))
            except Exception as exc:
                q.put((False, f"{lbl}: {exc}"))

        for lbl, fn in batch:
            threading.Thread(target=_run, args=(lbl, fn), daemon=True).start()

        deadline = time.monotonic() + timeout
        for _ in range(len(batch)):
            rem = deadline - time.monotonic()
            if rem <= 0:
                errors.append(f"Batch timed out after {timeout:.0f}s ({labels})")
                break
            try:
                ok, res = q.get(timeout=rem)
            except queue.Empty:
                errors.append(f"Batch timed out after {timeout:.0f}s ({labels})")
                break
            if ok:
                prov, mid, md, elapsed = res  # type: ignore[misc]
                console.print(f"[dim]? Winner [{mode}]: {prov} ({mid}) in {elapsed:.1f}s[/dim]")
                return md
            errors.append(str(res))

    raise RuntimeError("All configured AI providers failed:\n- " + "\n- ".join(errors))
