from pathlib import Path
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
            page.goto(url, wait_until="domcontentloaded", timeout=45000)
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
