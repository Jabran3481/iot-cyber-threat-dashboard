"""Screenshot every dashboard page and add the images to README.md.

Run from the project folder:
    pip install playwright
    playwright install chromium
    python scripts/capture_screenshots.py
"""
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
URL = "http://localhost:8599"
PAGES = ["Overview", "Theme & Objectives", "EDA", "Real-Time Traffic",
         "Threat & Severity", "AI Detection", "Advanced Analytics",
         "Insights", "Reports"]

server = subprocess.Popen(
    [sys.executable, "-m", "streamlit", "run", str(ROOT / "app.py"),
     "--server.headless=true", "--server.port=8599"], cwd=ROOT)
try:
    for _ in range(60):
        try:
            urllib.request.urlopen(URL)
            break
        except OSError:
            time.sleep(1)
    lines = ["## Screenshots", ""]
    (ROOT / "screenshots").mkdir(exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.goto(URL)
        sidebar = page.locator('[data-testid="stSidebar"]')
        sidebar.wait_for(timeout=60000)
        for name in PAGES:
            sidebar.get_by_text(name).click()
            time.sleep(8)
            file = re.sub(r"[^a-z]+", "-", name.lower()).strip("-") + ".png"
            page.screenshot(path=str(ROOT / "screenshots" / file))
            lines += [f"### {name}", f"![{name}](screenshots/{file})", ""]
        browser.close()
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    block = "<!-- screenshots:start -->\n" + "\n".join(lines) + "\n<!-- screenshots:end -->"
    text = re.sub(r"<!-- screenshots:start -->.*?<!-- screenshots:end -->",
                  lambda m: block, text, flags=re.S)
    readme.write_text(text, encoding="utf-8")
    print("Done: screenshots saved and README.md updated.")
finally:
    server.terminate()
