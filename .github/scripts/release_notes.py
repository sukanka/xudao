"""Generate bilingual stable release notes from a full Git checkout at HEAD."""

import argparse
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

STABLE = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
COMMIT = re.compile(r"([a-z]+)(?:\(([^)]+)\))?!?:\s+(.+)")
ZH_CN = Path("docs/i18n/zh-CN")

CATEGORIES = ("feat", "fix", "perf", "refactor", "docs", "test", "build")
CATEGORY_ALIASES = {"revert": "fix", "style": "refactor", "ci": "build"}
AREAS = {
    "linux": ("linux", "datapath", "ebpf", "netns", "process"),
    "proxy": ("proxy", "hysteria2", "tuic", "vless", "sniff"),
    "core": ("core", "runtime", "connections"),
    "config": ("config", "mihomo"),
    "rules": ("rules", "geosite", "provider", "providers"),
    "dns": ("dns",),
    "android": ("android",),
    "control": ("api", "cli", "dashboard"),
    "packaging": ("arch", "packaging", "systemd"),
    "tools": ("ci", "build", "xtask", "bench", "test"),
    "guides": ("readme", "adr"),
}

EN = {
    "language": "English",
    "highlights": "Highlights",
    "first": "First stable release",
    "since": "Changes since {previous}",
    "counts": "Commit counts by change type and project area",
    "empty": "No changes matched the release categories.",
    "history": "Browse commit history",
    "compare": "Compare releases",
    "packages": "Linux packages",
    "download": "For amd64 and arm64, choose a `.tar.gz` archive, Debian `.deb`, Fedora `.rpm` or Arch Linux `.pkg.tar.zst` package.",
    "verify": "Download [SHA256SUMS]({checksums}) alongside your package and run `sha256sum --ignore-missing -c SHA256SUMS` before installing.",
    "separator": ", ",
    "feat": "New features",
    "fix": "Bug fixes and reverts",
    "perf": "Performance improvements",
    "refactor": "Code cleanup",
    "docs": "Documentation",
    "test": "Test coverage",
    "build": "Builds and continuous integration",
    "linux": "Linux traffic capture and eBPF",
    "proxy": "proxy protocols and transports",
    "core": "proxy engine and connection management",
    "config": "configuration and mihomo compatibility",
    "rules": "routing rules and providers",
    "dns": "DNS resolution",
    "android": "Android VPN support",
    "control": "command line and control API",
    "packaging": "Linux packaging and services",
    "tools": "development tools and automation",
    "guides": "project guides and design decisions",
    "other": "other areas",
}


def git(*args):
    return subprocess.check_output(
        ["git", *args], encoding="utf-8", errors="replace"
    ).strip()


def previous_release(tag):
    def version(name):
        return tuple(map(int, name[1:].split(".")))

    target = version(tag)
    tags = git("tag", "--merged", "HEAD", "--list", "v*").splitlines()
    candidates = (t for t in tags if STABLE.fullmatch(t) and version(t) < target)
    return max(candidates, key=version, default=None)


def summarize(previous):
    revision = f"refs/tags/{previous}..HEAD" if previous else "HEAD"
    counts = {category: Counter() for category in CATEGORIES}
    for subject in git("log", "--no-merges", "--format=%s", revision, "--").split("\n"):
        match = COMMIT.fullmatch(subject)
        if not match:
            continue
        kind, scope, description = match.groups()
        scope = (scope or "").split("/")[0]
        if scope in ("release", "version") or re.match(
            r"(?:release v?\d|(?:bump|prepare) (?:the )?(?:version|release)\b)",
            description,
            re.I,
        ):
            continue
        category = CATEGORY_ALIASES.get(kind, kind)
        if category in counts:
            area = next(
                (key for key, scopes in AREAS.items() if scope in scopes), "other"
            )
            counts[category][area] += 1
    return counts


def highlights(path):
    if not path.is_file():
        return ""
    with path.open(encoding="utf-8") as source:
        text = source.read(8001)
    if len(text) > 8000:
        raise ValueError(f"Highlights exceed 8000 characters in {path}")
    return "\n".join(
        line if line.startswith(("- ", "* ", "+ ", " ", "\t")) else f"- {line}"
        for line in text.strip().splitlines()
        if line.strip()
    )


def section(labels, curated, counts, previous, tag, repo):
    blocks = [f"## {labels['language']}"]
    if curated:
        blocks.extend([f"### {labels['highlights']}", curated])
    if previous:
        blocks.append("### " + labels["since"].format(previous=previous))
        link = f"[{labels['compare']}]({repo}/compare/{previous}...{tag})"
    else:
        blocks.append("### " + labels["first"])
        link = f"[{labels['history']}]({repo}/commits/{tag})"

    rows = []
    for category, areas in counts.items():
        if not areas:
            continue
        total = sum(areas.values())
        # Keep the four most active named areas and account for the rest together.
        top = [(key, n) for key, n in areas.most_common() if key != "other"][:4]
        row = f"- **{labels[category]} ({total})**"
        if top:
            remaining = total - sum(n for _, n in top)
            if remaining:
                top.append(("other", remaining))
            row += " — " + labels["separator"].join(
                f"{labels[key]} ({n})" for key, n in top
            )
        rows.append(row)
    if rows:
        blocks.extend([labels["counts"], "\n".join(rows)])
    else:
        blocks.append(labels["empty"])
    blocks.extend(
        [
            link,
            f"### {labels['packages']}",
            labels["download"],
            labels["verify"].format(
                checksums=f"{repo}/releases/download/{tag}/SHA256SUMS"
            ),
        ]
    )
    return "\n\n".join(blocks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="Stable release tag, e.g. v0.1.1")
    tag = parser.parse_args().tag
    if not STABLE.fullmatch(tag):
        parser.error("expected a stable release tag in vX.Y.Z format")

    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    repo = server + "/" + os.environ.get("GITHUB_REPOSITORY", "sukanka/xudao")
    try:
        previous = previous_release(tag)
        counts = summarize(previous)
        catalog = Path(__file__).resolve().parents[2] / ZH_CN / "release-notes.json"
        zh = json.loads(catalog.read_text(encoding="utf-8"))
        blocks = [f"# xudao {tag}"]
        for labels, root in ((EN, Path("docs")), (zh, ZH_CN)):
            curated = highlights(root / "releases" / f"{tag}.md")
            blocks.append(section(labels, curated, counts, previous, tag, repo))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    print("\n\n".join(blocks))


if __name__ == "__main__":
    main()
