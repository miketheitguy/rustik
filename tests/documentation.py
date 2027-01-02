"""Check local Markdown references, JSON examples and published installer names."""
import json
from pathlib import Path
import re
import shlex
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return path.read_text(encoding="utf-8")


def check_assets():
    workflow = read(ROOT / ".github/workflows/release.yml").replace("\\\n", " ")
    command, = (line for line in workflow.splitlines()
                if line.strip().startswith("gh release create "))
    assets = {word.replace("${version}", "<version>") for word in shlex.split(command)
              if word.startswith(("rustik-", "rustik_", "rustik.")) or word == "SHA256SUMS"}
    guide = read(ROOT / "docs/development/releases.md").split("## Publish a GitHub Release")[1]
    documented = set(re.findall(r"`(rustik[-_.][^` ]+|SHA256SUMS)`", guide.split("\n## ")[0]))
    assert assets and assets == documented, (assets, documented)
    start = read(ROOT / "docs/install.md")
    linux = read(ROOT / "packaging/linux/README.md")
    assert "rustik.msixbundle" in start and "SHA256SUMS" in start
    for asset in assets:
        if asset.endswith(".deb"):
            assert asset in linux, asset
    print(f"PASS {len(assets)} documented release assets")


def check_guides():
    guides = list(ROOT.glob("*.md"))
    for folder in ("docs", ".agents/guides", "packaging", "tests"):
        guides.extend((ROOT / folder).rglob("*.md"))
    docs = ROOT / "docs"
    navigation = {}
    links = examples = 0
    for guide in guides:
        source = read(guide)
        for example in re.findall(r"^ *```json\n(.*?)^ *```", source, re.M | re.S):
            json.loads(example)
            examples += 1
        for link in re.findall(r"\]\(([^\s)]+)\)", source):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target = guide.parent / unquote(url.path) if url.path else guide
            assert target.exists(), (guide, link)
            if guide.name == "README.md" and guide.is_relative_to(docs):
                navigation.setdefault(guide, set()).add(target.resolve())
            if url.fragment and target.suffix == ".md":
                headings = re.findall(r"^#+ (.+)$", read(target), re.M)
                anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                assert unquote(url.fragment) in anchors, (guide, link)
            links += 1
    for page in docs.rglob("*.md"):
        if page == docs / "README.md":
            continue
        parent = page.parent.parent if page.name == "README.md" else page.parent
        index = parent / "README.md"
        assert page in navigation.get(index, set()), f"Link {page} from {index}"
    print(f"PASS {len(guides)} guides, {links} local links and {examples} JSON examples")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check_assets()
    check_guides()
