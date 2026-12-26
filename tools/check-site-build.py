#!/usr/bin/env python3
"""Verify the production documentation build and its navigation."""
import argparse
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = []
        self.brand_links = []
        self.theme_modes = set()
        self.ids = set()
        self.classes = set()
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        self.classes.update((attrs.get("class") or "").split())
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
            if {"title", "brand"}.intersection((attrs.get("class") or "").split()):
                self.brand_links.append(attrs["href"])
        if tag == "input" and attrs.get("type") == "radio" and (attrs.get("name") or "").endswith("-theme-mode"):
            self.theme_modes.add(attrs.get("value"))


def verify(dist, base):
    pages = {p.relative_to(dist).as_posix(): Page(p) for p in dist.rglob("*.html")}
    assert "index.html" in pages, "Homepage missing"
    home = pages["index.html"]
    assert "stratum-landing" in home.classes, "Homepage must render the landing page"
    assert "documentation/index.html" in pages, "Documentation overview missing"
    assert base + "documentation/" in home.links, "Homepage must link to documentation"
    assert base + "roadmap.html" in home.links, "Homepage must link to roadmap"
    assert "stratum-diagram" in pages["documentation/index.html"].classes
    for route in ("architecture/core.html", "architecture/modules.html",
                  "guide/first-run.html", "modules/catalog.html", "rollout.html"):
        assert "stratum-diagram" in pages[route].classes, f"Missing diagram: {route}"
    en_home = pages["en/index.html"]
    assert "stratum-landing" in en_home.classes, "English landing page missing"
    assert base + "en/documentation/" in en_home.links, "English homepage must link to English docs"
    assert base + "en/roadmap.html" in en_home.links, "English homepage must link to English roadmap"
    for route in ("documentation/index.html", "architecture/core.html",
                  "architecture/modules.html", "guide/first-run.html",
                  "modules/catalog.html", "rollout.html"):
        assert "stratum-diagram" in pages["en/" + route].classes, f"Missing English diagram: {route}"
    assert (dist / "stratum.svg").is_file()
    assert not (dist / "private").exists(), "Private documentation was built"
    css = "".join(p.read_text(encoding="utf-8") for p in (dist / "assets").glob("*.css"))
    assert ".dark .stratum-landing{" in css, "Dark palette must be scoped to landing page"
    assert ".dark .stratum-landing .brand img{" in css, "Logo filter must be scoped to the logo"
    assert ".dark{filter:" not in css, "Theme filter must not affect the entire document"
    failures = []
    for route, page in pages.items():
        if route == "404.html":
            continue
        if page.theme_modes != {"auto", "light", "dark"}:
            failures.append(f"{route}: missing shared three-state theme selector")
        expected_home = base + ("en/" if route.startswith("en/") else "?lang=ru")
        if expected_home not in page.brand_links:
            failures.append(f"{route}: logo must link to locale homepage")
        if "language-control" not in page.classes:
            failures.append(f"{route}: missing language selector")
    for route, page in pages.items():
        if route == "404.html":
            continue
        for href in page.links:
            parsed = urlsplit(urljoin("https://site.invalid" + base + route, href))
            if parsed.netloc != "site.invalid":
                continue
            path = unquote(parsed.path)
            if not path.startswith(base):
                failures.append(f"{route}: outside base: {href}")
                continue
            target = path[len(base):]
            if path.endswith("/"):
                target += "index.html"
            elif not (dist / target).exists():
                target += ".html"
            if not (dist / target).is_file():
                failures.append(f"{route}: missing target: {href}")
            elif parsed.fragment and target in pages and unquote(parsed.fragment) not in pages[target].ids:
                failures.append(f"{route}: missing anchor: {href}")
    assert not failures, "\n".join(failures)
    print(f"PASS: {len(pages)} HTML pages, homepage, diagrams, all internal links and anchors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--base", default="/stratum/")
    args = parser.parse_args()
    verify(args.dist, args.base)
