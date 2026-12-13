"""Select the release channel and Linux package version for the checked-out push."""

import os
import re
import subprocess
import tomllib

NUMBER = r"(?:0|[1-9][0-9]*)"
STABLE = re.compile(rf"release: v({NUMBER}\.{NUMBER}\.{NUMBER})")


def release_version(message: str, version: str, run: str, sha: str) -> tuple[str, str]:
    # Git's %s folds lines and trims whitespace. Match the raw first line instead.
    subject = message.partition("\n")[0]
    if subject.lstrip().startswith("release:"):
        match = STABLE.fullmatch(subject)
        if not match:
            raise ValueError("Expected an exact release: vX.Y.Z subject")
        if match[1] != version:
            raise ValueError("Release version does not match workspace.package.version")
        return "stable", version

    # Only emit package-safe characters into the Actions output file.
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("Invalid workspace.package.version")
    base = re.sub(r"[+-]", ".", version)
    return "nightly", f"{base}.r{run}.g{sha[:7]}"


if __name__ == "__main__":
    with open("Cargo.toml", "rb") as manifest:
        version = tomllib.load(manifest)["workspace"]["package"]["version"]
    message = subprocess.check_output(["git", "log", "-1", "--format=%B", "HEAD"])
    try:
        channel, package = release_version(
            message.decode(errors="replace"),
            version,
            os.environ["GITHUB_RUN_NUMBER"],
            os.environ["GITHUB_SHA"],
        )
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print(f"channel={channel}")
    print(f"package_version={package}")
