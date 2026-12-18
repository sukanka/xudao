#!/usr/bin/env python3
"""Stage notices for the CI debug APK after :app:collectDebugNoticesInputs."""

import json
import re
import shutil
import sys
from io import BytesIO
from pathlib import Path
from subprocess import check_output
from zipfile import ZipFile

TARGETS = ("aarch64-linux-android", "armv7-linux-androideabi", "x86_64-linux-android")
MANIFEST = Path("android/app/build/debug-notices.tsv")
NOTICE = re.compile(
    r"(?:licen[cs]es?|unlicense|copying|copyrights?|notices?)(?:[._ -].*)?", re.I
)

# Some of these projects publish JARs without a top-level license file.
APACHE_PROJECTS = {
    "androidx.": "AndroidX and Jetpack Compose (Android Open Source Project)",
    "org.jetbrains.kotlin:": "Kotlin (JetBrains)",
    "org.jetbrains.kotlinx:": "Kotlin libraries (JetBrains)",
    "org.jetbrains:annotations:": "JetBrains Java Annotations",
    "com.squareup.okhttp3:": "OkHttp (Square, Inc.)",
    "com.squareup.okio:": "Okio (Square, Inc.)",
    "com.google.guava:": "Guava (Google)",
}


def is_notice(path):
    return path.suffix not in (".class", ".rs") and (
        NOTICE.fullmatch(path.name) or path.parent.name.lower() == "licenses"
    )


def decode_notice(data):
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def archive_notices(source):
    with ZipFile(source) as archive:
        for entry in archive.infolist():
            path = Path(entry.filename)
            if path.suffix == ".jar":  # classes.jar and libs/*.jar inside AARs
                yield from archive_notices(BytesIO(archive.read(entry)))
            elif not entry.is_dir() and is_notice(path):
                text = decode_notice(archive.read(entry))
                if "publicsuffix" in path.parts:
                    text = "Public Suffix List (https://publicsuffix.org/)\n" + text
                yield text


def android_packages():
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        module, artifact = line.split("\t", 1)
        texts = list(archive_notices(artifact))
        for prefix, project in APACHE_PROJECTS.items():
            if module.startswith(prefix):
                texts.insert(
                    0,
                    f"{project}\nApache-2.0 (https://www.apache.org/licenses/LICENSE-2.0)",
                )
                break
        yield module, texts


def rust_packages():
    # Metadata locates the actual registry sources. Only the target trees select packages.
    tree = ["cargo", "tree", "--locked", "-p", "xudao-android", "--features", "jni"]
    tree += ["--edges", "normal,no-proc-macro", "--prefix", "none", "--color", "never"]
    runtime = set()
    for target in TARGETS:
        output = check_output([*tree, "--target", target], encoding="utf-8")
        runtime.update(line.partition(" (")[0] for line in output.splitlines())
    command = ["cargo", "metadata", "--locked", "--format-version", "1"]
    metadata = json.loads(check_output([*command, "--features", "xudao-android/jni"]))
    for pkg in metadata["packages"]:
        name = f"{pkg['name']} v{pkg['version']}"
        source = pkg["source"] or ""
        if name not in runtime or not source.startswith(("registry+", "sparse+")):
            continue
        root = Path(pkg["manifest_path"]).parent
        files = {p for p in root.rglob("*") if is_notice(p) and p.is_file()}
        if pkg["license_file"]:
            files.add(root / pkg["license_file"])
        # Preserve the SPDX expression and all supplied alternatives for dual-licensed crates.
        if pkg["license"]:
            name += f" ({pkg['license']})"
        yield name, [decode_notice(p.read_bytes()) for p in sorted(files)]


def main(bundle):
    sources = check_output(
        ["sh", "packaging/common/source-notices.sh", "."], encoding="utf-8"
    )
    sections = ["Vendored and adapted sources", sources.strip()]
    documents = {}
    for title, packages in (
        ("Android runtime", android_packages()),
        ("Rust runtime", rust_packages()),
    ):
        index = []
        for name, texts in packages:
            references = set()
            for text in texts:
                text = text.replace("\r\n", "\n").strip()
                if text:
                    key = " ".join(text.split())
                    number, _ = documents.setdefault(key, (len(documents) + 1, text))
                    references.add(number)
            refs = ", ".join(map(str, sorted(references))) or "no bundled notice found"
            index.append(f"{name} [{refs}]")
        if not index:
            sys.exit(f"No packages resolved for {title}")
        sections.extend((title, "\n".join(sorted(index))))

    sections.extend(f"[{number}]\n{text}" for number, text in documents.values())
    output = bundle / "assets/xudao/licenses"
    output.mkdir(parents=True, exist_ok=True)
    shutil.copyfile("LICENSE", output / "LICENSE")
    (output / "THIRD-PARTY-NOTICES.txt").write_text(
        "\n\n".join(sections) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
