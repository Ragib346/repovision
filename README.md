# repovision

repovision scans a local codebase, masks exposed secrets in memory, captures application interface screenshots through headless Chromium or directory ingestion, and writes a structured README file using multimodal LLM APIs.

## Features

- **Filesystem traversal and ASCII tree generation:** `repovision.scanner:scan_repository` walks project directories, skips build artifacts and virtual environments via `IGNORED_DIRS`, filters by `ALLOWED_EXTENSIONS`, prioritizes build definitions via `PRIORITY_FILENAMES`, and renders structure with `repovision.scanner:build_directory_tree`.
- **Secret detection and text masking:** `repovision.security:SECRET_PATTERNS` evaluates source lines against regular expressions for AWS keys, OpenAI keys, GitHub tokens, database URIs, and private key headers. `repovision.security:check_sensitive_files` flags credential files such as `.env` and `id_rsa`. `repovision.security:scan_and_redact` replaces sensitive values with `***REDACTED***` before any network call.
- **Execution halting on exposure:** The `--strict` flag in `repovision.main:generate` terminates the process with exit code 1 if unmasked secrets or sensitive configuration files are found.
- **Headless browser screenshot capture:** `repovision.vision:capture_url_screenshot` launches Playwright Chromium, renders a URL at a 1280x800 desktop viewport, and writes a PNG to an output directory.
- **Visual image preprocessing:** `repovision.vision:collect_visuals` reads local image directories or captured browser screenshots. `repovision.vision:optimize_image` scales images to a maximum boundary of 1280x1280 pixels using Lanczos resampling via Pillow.
- **Multi-provider API dispatch:** `repovision.generator:build_prompt` assembles prompt payloads capped by character limits. `repovision.generator:generate_readme_content` executes inference against Google Gemini (`google-genai`), GitHub Models, OpenRouter, Cerebras, or Zhipu AI, with model routing governed by the `--deep` flag.

## Architecture

The CLI is built with Typer in `repovision.main:app` and exposes two subcommands: `scan` for standalone security audits and `generate` for document synthesis.

During generation, `repovision.scanner:scan_repository` gathers source files and feeds raw text through `repovision.security:scan_and_redact`. If `--strict` is set and `repovision.security:check_sensitive_files` or pattern matching returns findings, the command aborts before making network calls. When visual options are provided, `repovision.vision:collect_visuals` retrieves screenshots from Playwright or disk and scales them via Pillow. Finally, `repovision.generator:generate_readme_content` formats the collected context and sends it to the configured LLM endpoint. `repovision.validator:validate_readme` checks generated markdown for hallucinated file references, and `repovision.validator:merge_readme_sections` preserves user-written notes when `--update` is used.

```mermaid
flowchart TD
    CLI["repovision CLI (repovision.main:app)"] --> SCAN["repovision.main:scan"]
    CLI --> GEN["repovision.main:generate"]

    SCAN --> SCAN_REPO["repovision.scanner:scan_repository"]
    GEN --> SCAN_REPO

    SCAN_REPO --> SENS_FILES["repovision.security:check_sensitive_files"]
    SCAN_REPO --> REDACT["repovision.security:scan_and_redact"]
    SCAN_REPO --> BUILD_TREE["repovision.scanner:build_directory_tree"]

    SENS_FILES --> FINDINGS["repovision.security:SecurityFinding"]
    REDACT --> FINDINGS

    FINDINGS --> STRICT{"--strict flag and findings exist?"}
    STRICT -- Yes --> ABORT["Exit process with code 1"]
    STRICT -- No --> VISUAL{"--url or --images provided?"}

    VISUAL -- "--url" --> PLAYWRIGHT["repovision.vision:capture_url_screenshot"]
    VISUAL -- "--images" --> LOCAL["repovision.vision:collect_visuals"]
    VISUAL -- Neither --> PROMPT["repovision.generator:build_prompt"]

    PLAYWRIGHT --> OPTIMIZE["repovision.vision:optimize_image"]
    LOCAL --> OPTIMIZE
    OPTIMIZE --> PROMPT

    PROMPT --> DISPATCH["repovision.generator:generate_readme_content"]
    DISPATCH --> GEMINI["_call_gemini (Google GenAI SDK)"]
    DISPATCH --> COMPAT["_call_compat (OpenRouter / GitHub Models / Cerebras / Zhipu AI)"]

    GEMINI --> WRITE["Write README.md to disk"]
    COMPAT --> WRITE
```

## Project Structure

```text
repovision/
├── repovision/
│   ├── __init__.py
│   ├── generator.py   # LLM payload assembly, provider routing, and API execution
│   ├── main.py        # Typer CLI interface, scan and generate commands
│   ├── scanner.py     # Directory walking, file filtering, and tree construction
│   ├── security.py    # Regex token scanning and in-memory text redaction
│   ├── validator.py   # README hallucination checks and section merging
│   └── vision.py      # Playwright screenshot capture and Pillow image scaling
├── .env
├── .env.example
├── .gitignore
├── pyproject.toml     # Project metadata, dependencies, and CLI script entrypoint
├── README.md
└── setup.py
```

## Setup & Usage

### Prerequisites

- Python 3.10 or later
- At least one valid API key for a supported model provider:
  - Google Gemini (`GEMINI_API_KEY`)
  - GitHub Models (`GITHUB_TOKEN`)
  - OpenRouter (`OPENROUTER_API_KEY`)
  - Cerebras (`CEREBRAS_API_KEY`)
  - Zhipu AI (`ZHIPU_API_KEY`)

### Installation

Clone the repository and install the package in editable mode:

```bash
git clone https://github.com/your-username/repovision.git
cd repovision
pip install -e .
```

If browser screenshot capture via `--url` is required, install the Playwright Chromium dependencies:

```bash
playwright install chromium
```

Copy `.env.example` to `.env` and configure provider keys:

```bash
cp .env.example .env
```

```env
GEMINI_API_KEY=your_gemini_key_here
GITHUB_TOKEN=your_github_token_here
OPENROUTER_API_KEY=your_openrouter_key_here
CEREBRAS_API_KEY=your_cerebras_key_here
ZHIPU_API_KEY=your_zhipu_key_here
```

### Command-Line Interface

The executable is mapped to `repovision.main:app` through the `repovision` command.

#### Scan codebase for hardcoded credentials

Run a standalone security audit on a target directory without dispatching LLM generation requests:

```bash
repovision scan .
```

#### Generate README documentation

Generate a `README.md` for the current directory:

```bash
repovision generate .
```

Generate documentation with an automated browser capture of a local development server:

```bash
repovision generate . --url http://localhost:3000
```

Generate documentation using existing local application screenshots:

```bash
repovision generate . --images ./docs/screenshots
```

Halt execution if any hardcoded secret or uncommitted environment file is found:

```bash
repovision generate . --strict
```

Target complex repositories with extended reasoning context (`--deep`) and specify a custom output path (`--output`):

```bash
repovision generate /path/to/project --deep --output OUTPUT_README.md --strict
```

Preserve existing README notes and update only managed sections:

```bash
repovision generate . --update
```

### CLI Flag Reference

#### `repovision scan`

| Argument / Flag | Type | Default | Description |
|---|---|---|---|
| `PATH` | Positional Argument | `.` | Target directory to scan for code and security findings. |

#### `repovision generate`

| Argument / Flag | Type | Default | Description |
|---|---|---|---|
| `PATH` | Positional Argument | `.` | Target directory to index and document. |
| `--url`, `-u` | String Option | `None` | URL to load in headless Chromium for a visual interface screenshot. |
| `--images`, `-i` | String Option | `None` | Directory path containing local UI screenshot image files. |
| `--output`, `-o` | String Option | `README.md` | Destination file path for generated markdown content. |
| `--strict` | Boolean Flag | `False` | Halts execution immediately if exposed credentials or sensitive files exist. |
| `--deep` | Boolean Flag | `False` | Increases character budget caps and routes prompts to reasoning-capable models. |
| `--update` | Boolean Flag | `False` | Preserves existing README notes and updates only managed sections. |
