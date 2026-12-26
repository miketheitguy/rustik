"""Extract identifiers from the reference snapshots. No network access at test time."""
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "target" / "spec"


def index():
    inventory = {}
    for name in ("modern.html", "rfc1459.txt", "rfc2810.txt", "rfc2811.txt", "rfc2812.txt"):
        data = (CACHE / name).read_bytes()
        text = data.decode("utf8")
        section = {"sha256": sha256(data).hexdigest()}
        if name == "modern.html":
            section["commands"] = sorted(set(c.upper() for c in re.findall(
                r'<h3 id="([a-z]+)-message">', text)))
            section["numerics"] = sorted(set(re.findall(r'<h3 id="[^"]+-(\d{3})">', text)))
            section["tokens"] = sorted(set(c.upper() for c in re.findall(
                r'<h3 id="([a-z]+)-parameter">', text)))
        elif name in ("rfc1459.txt", "rfc2812.txt"):
            section["commands"] = sorted(set(re.findall(r"(?m)^\s*Command:\s+([A-Z]+)", text)))
            section["numerics"] = sorted(set(re.findall(r"\b(\d{3})[ \t]+(?:RPL|ERR)_", text)))
        inventory[name] = section
    return inventory


if __name__ == "__main__":
    result = index()
    for name, group in result.items():
        print(name, {k: len(v) for k, v in group.items() if k != "sha256"})
    (ROOT / "tests" / "spec-index.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf8", newline="\n")
