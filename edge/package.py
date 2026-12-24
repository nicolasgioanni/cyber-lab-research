"""Package reviewed documents inside the gate and give presentation assets immutable URLs."""
import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from policies import POLICY_REVISION, POLICY_TITLES
SITE = ROOT / "site"
# Only files in this list may be served before admission. Dependency order matters:
# styles reference the fingerprinted font, then HTML references the final styles.
ASSETS = ("OFL.txt", "portfolio-LICENSE.txt", "lab-mark.png", "space-grotesk-latin.woff2",
          "theme.js", "admission.js", "accounts.js", "session.js", "private.js", "review.js", "dashboard.js", "portfolio-tokens.css", "portfolio.css", "portal.css")
CSS_URL = re.compile(r"""url\(\s*(["']?)([^)'"]+)\1\s*\)""")
HTML_ASSET = re.compile(r"""(\b(?:href|src)\s*=\s*)(["'])((?:\./|/)?assets/[^"']+)\2""")
RELEASE_HASH = re.compile(r"\.[0-9a-f]{16}(?=\.[^.]+$)")
OUTPUT_FILES = {"404.html", "_worker.js", "_routes.json", "_headers"}


class PageAssets(HTMLParser):
    """Track browser-fetched shell dependencies, excluding navigation links."""

    def __init__(self):
        super().__init__()
        self.urls = set()

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag in ("script", "img"):
            self.urls.add(values.get("src", ""))
        if tag == "link" and set(values.get("rel", "").split()) & {"stylesheet", "icon", "preload"}:
            self.urls.add(values.get("href", ""))


def render_document(path, asset_urls):
    def rewrite_asset(match):
        prefix, quote, target = match.groups()
        return prefix + quote + asset_urls[urljoin("/", target)] + quote

    page = HTML_ASSET.sub(rewrite_asset, path.read_text())
    assets = PageAssets()
    assets.feed(page)
    required = {asset_urls["/assets/" + name] for name in ("portfolio-tokens.css", "portal.css", "theme.js")}
    if not required.issubset(assets.urls) or assets.urls.difference(asset_urls.values()):
        raise ValueError(f"{path.name} references unsupported assets or omits its theme, styles or script")
    return page


def assets_for_release():
    urls = {}
    files = {}
    for name in ASSETS:
        source = SITE / "assets" / name
        data = source.read_bytes()
        if source.suffix == ".css":
            def replace_url(match):
                if match.group(2).strip().startswith("data:"):
                    return match.group(0)
                original = urljoin("/assets/" + name, match.group(2).strip())
                return 'url("' + urls[original] + '")'
            data = CSS_URL.sub(replace_url, data.decode()).encode()
        if source.suffix == ".txt":
            filename = name
        else:
            fingerprint = hashlib.sha256(data).hexdigest()[:16]
            filename = f"{source.stem}.{fingerprint}{source.suffix}"
        urls["/assets/" + name] = "/assets/" + filename
        files["assets/" + filename] = data
    return urls, files


def package(output, *, owner=False):
    # Only the public build is a Pages project. A separate Worker may serve the
    # owner host. Its static asset binding never points at the script or HTML.
    if owner and (ROOT / "dist").resolve() in (output.resolve(), *output.resolve().parents):
        raise ValueError("Owner builds must be outside the public Pages directory")
    site = SITE / "owner" if owner else SITE
    static = output / "static" if owner else output
    asset_urls, files = assets_for_release()
    routes = [*POLICY_TITLES, "/login", "/dashboard", "/review", "/private-shell"]
    if not owner:
        routes.append("/signup")
    documents = {route: render_document(site / (route[1:] + ".html"), asset_urls)
                 for route in ["/entry", "/exit", *routes]}
    if not owner:
        documents["/"] = render_document(site / "index.html", asset_urls)
    for route in ("/entry", "/login") if owner else ("/entry", "/login", "/signup"):
        if documents[route].count("__TURNSTILE_SITEKEY__") != 1:
            raise ValueError(f"{route} must have exactly one widget site key placeholder")

    static.mkdir(parents=True, exist_ok=True)
    allowed = set(files) if owner else set(files) | OUTPUT_FILES
    stale = [p for p in static.rglob("*") if p.is_file() and p.relative_to(static).as_posix() not in allowed]
    # Rebuild outputs from previous releases without accepting arbitrary static files.
    known_assets = set(ASSETS) | {"portrait.png", "study.js", "study.css"}
    for path in stale:
        if path.parent != static / "assets" or RELEASE_HASH.sub("", path.name) not in known_assets:
            raise ValueError(f"Unexpected file {path}. Use a fresh output directory.")
    for path in stale:
        path.unlink()
    (static / "assets").mkdir(exist_ok=True)
    for filename, data in files.items():
        (static / filename).write_bytes(data)

    schema = []
    for filename in ("account-schema.sql", "schema.sql", "monitor-schema.sql"):
        schema.append([])
        statement = ""
        for line in (ROOT / "edge" / filename).read_text().splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                schema[-1].append(statement.strip())
                statement = ""
        if statement.strip():
            raise ValueError(f"Incomplete SQL in {filename}")
    source = (ROOT / "edge/worker.mjs").read_text()
    for name, value in [("OWNER_PORTAL", owner), ("DOCUMENTS", documents), ("POLICY_ROUTES", list(POLICY_TITLES)), ("REVISION", POLICY_REVISION), ("SCHEMA", schema), ("ASSETS", asset_urls)]:
        marker = f"/* PACK:{name} */ null"
        if source.count(marker) != 1:
            raise ValueError(f"Worker pack marker missing or ambiguous: {name}")
        source = source.replace(marker, json.dumps(value, ensure_ascii=True))
    for marker, filename in [("ACCOUNTS_CODE", "accounts/worker.bundle.js"), ("REVIEW_CODE", "review.mjs"), ("ENTRY_CODE", "entry.mjs"), ("MONITOR_CODE", "monitor.mjs"), ("DASHBOARD_CODE","dashboard.mjs")]:
        placeholder = f"/* PACK:{marker} */"
        if source.count(placeholder) != 1:
            raise ValueError(f"Expected one {marker} insertion")
        source = source.replace(placeholder, (ROOT / "edge" / filename).read_text())
    if owner:
        (output / "owner.mjs").write_text(source)
        return
    (output / "_worker.js").write_text(source)
    (output / "_routes.json").write_text(json.dumps({"version": 1, "include": ["/*"], "exclude": []}) + "\n")
    (output / "404.html").write_text("<!doctype html><html lang=en><meta charset=utf-8><title>Lab temporarily unavailable</title><h1>Lab temporarily unavailable</h1><p>Admission checks are unavailable. Please try again later.</p></html>\n")
    shutil.copyfile(SITE / "_headers", output / "_headers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--owner", action="store_true", help="build the isolated owner Worker")
    args = parser.parse_args()
    package(args.output or ROOT / (".local/owner" if args.owner else "dist"), owner=args.owner)
