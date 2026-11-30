#!/usr/bin/env python3
"""Cut a fermentanyl release and publish it through GitHub Actions.

The script bumps ``__version__``, moves the ``Unreleased`` changelog entries
under a dated heading, runs the check suite, commits, tags, pushes and creates
the GitHub release that triggers the ``Publish`` workflow.

Examples:
    python scripts/release.py --bump patch
    python scripts/release.py 0.2.0 --dry-run
    python scripts/release.py 0.2.0 --no-publish

Run it from a clean ``main`` checkout that matches ``origin/main``.
"""

from __future__ import annotations

import argparse
import datetime
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INIT = ROOT / "src" / "fermentanyl" / "__init__.py"
CHANGELOG = ROOT / "CHANGELOG.md"

_VERSION_LINE = re.compile(
    r'^__version__ = "(?P<version>\d+\.\d+\.\d+)"$', re.MULTILINE
)
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_CHANGELOG_SECTION = re.compile(
    r"^## \[Unreleased\]\s*\n(?P<body>.*?)(?=^## \[)",
    re.MULTILINE | re.DOTALL,
)
_CHANGELOG_LINK = re.compile(r"^\[Unreleased\]: (?P<url>\S+)$", re.MULTILINE)

_CHECKS = (
    (sys.executable, "-m", "ruff", "check", "src", "tests"),
    (sys.executable, "-m", "ruff", "format", "--check", "src", "tests"),
    (sys.executable, "-m", "pytest"),
    (sys.executable, "-m", "pytest", "--doctest-modules", "src/fermentanyl"),
)


class ReleaseError(RuntimeError):
    """Raised when the release cannot proceed safely."""


def run(*command: str, capture: bool = False) -> str:
    """Run a command in the repository, streaming output unless captured."""
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=capture)
    if result.returncode:
        detail = result.stderr.strip() if capture and result.stderr else "see output"
        raise ReleaseError(f"{' '.join(command)} failed: {detail}")
    return result.stdout.strip() if capture and result.stdout else ""


def git(*arguments: str, capture: bool = True) -> str:
    """Run a git command in the repository."""
    return run("git", *arguments, capture=capture)


def parse_version(value: str) -> tuple[int, int, int]:
    """Parse ``X.Y.Z`` into a comparable tuple."""
    if not _VERSION.match(value):
        raise ReleaseError(f"expected a version like 0.2.0, got {value!r}")
    major, minor, patch = (int(part) for part in value.split("."))
    return major, minor, patch


def format_version(parts: tuple[int, int, int]) -> str:
    """Render a version tuple as ``X.Y.Z``."""
    return ".".join(str(part) for part in parts)


def bump_version(current: str, part: str) -> str:
    """Return the next major, minor or patch version."""
    major, minor, patch = parse_version(current)
    if part == "major":
        return format_version((major + 1, 0, 0))
    if part == "minor":
        return format_version((major, minor + 1, 0))
    if part == "patch":
        return format_version((major, minor, patch + 1))
    raise ReleaseError(f"unknown bump part: {part}")


def read_version(text: str) -> str:
    """Extract the version assigned to ``__version__``."""
    match = _VERSION_LINE.search(text)
    if match is None:
        raise ReleaseError(f"no __version__ assignment found in {INIT}")
    return match.group("version")


def replace_version(text: str, version: str) -> str:
    """Replace the ``__version__`` assignment, keeping the rest of the file."""
    return _VERSION_LINE.sub(f'__version__ = "{version}"', text, count=1)


def update_changelog(text: str, version: str, date: str) -> str:
    """Move Unreleased entries under a dated heading and refresh link refs."""
    section = _CHANGELOG_SECTION.search(text)
    if section is None:
        raise ReleaseError("CHANGELOG.md has no [Unreleased] section")
    body = section.group("body").strip("\n")
    if not body:
        raise ReleaseError("[Unreleased] is empty; nothing to release")

    heading = f"## [{version}] - {date}"
    replacement = f"## [Unreleased]\n\n{heading}\n\n{body}\n\n"
    text = text[: section.start()] + replacement + text[section.end() :]

    link = _CHANGELOG_LINK.search(text)
    if link is None:
        raise ReleaseError("CHANGELOG.md has no [Unreleased]: link reference")
    url = link.group("url")
    prefix, separator, target = url.partition("/compare/")
    previous = target.split("...", 1)[0] if separator else ""
    if not prefix or not previous.startswith("v"):
        raise ReleaseError(f"unexpected [Unreleased] URL: {url}")

    references = (
        f"[Unreleased]: {prefix}/compare/v{version}...HEAD\n"
        f"[{version}]: {prefix}/compare/{previous}...v{version}"
    )
    return text[: link.start()] + references + text[link.end() :]


def ensure_release_branch(version: str) -> None:
    """Refuse to tag anything that is not clean, current ``main``."""
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if branch != "main":
        raise ReleaseError(f"releases must be cut from main, not {branch!r}")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ReleaseError("main has uncommitted changes; commit or stash them first")

    git("fetch", "origin", "main", capture=False)
    if git("rev-parse", "HEAD") != git("rev-parse", "origin/main"):
        raise ReleaseError("local main is not up to date with origin/main")

    tag = f"v{version}"
    exists = subprocess.run(
        ("git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"),
        cwd=ROOT,
        capture_output=True,
    )
    if exists.returncode == 0:
        raise ReleaseError(f"tag {tag} already exists")


def run_gate() -> None:
    """Run the same checks as CI."""
    for command in _CHECKS:
        print(f"+ {' '.join(command)}")
        run(*command, capture=False)


def build_artifacts() -> None:
    """Build the bumped tree and validate the sdist and wheel."""
    shutil.rmtree(ROOT / "dist", ignore_errors=True)
    print("+ python -m build")
    run(sys.executable, "-m", "build", capture=False)
    artifacts = sorted((ROOT / "dist").glob("*"))
    if not artifacts:
        raise ReleaseError("build produced no artifacts in dist/")
    print("+ twine check dist/*")
    run(sys.executable, "-m", "twine", "check", *map(str, artifacts), capture=False)


def commit_and_push(version: str) -> None:
    """Commit the version bump and changelog, then push the tag."""
    tag = f"v{version}"
    git("add", str(INIT), str(CHANGELOG))
    git("commit", "-m", f"chore(release): {tag}")
    git("tag", "-a", tag, "-m", tag)
    git("push", "origin", "main", capture=False)
    git("push", "origin", tag, capture=False)


def publish_release(version: str) -> None:
    """Create the GitHub release that triggers the Publish workflow."""
    tag = f"v{version}"
    if subprocess.run(("gh", "--version"), capture_output=True).returncode:
        print("gh is not installed; create the GitHub release from the web UI.")
        return
    run(
        "gh",
        "release",
        "create",
        tag,
        "--verify-tag",
        "--generate-notes",
        "--title",
        tag,
        capture=False,
    )
    print(f"Created {tag}; the Publish workflow will upload it to PyPI.")


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and cut the release."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", nargs="?", help="explicit version, e.g. 0.2.0")
    parser.add_argument(
        "--bump", choices=("major", "minor", "patch"), help="bump the current version"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="show the changes without writing"
    )
    parser.add_argument(
        "--no-checks", action="store_true", help="skip tests, build and twine check"
    )
    parser.add_argument(
        "--no-publish",
        action="store_true",
        help="commit, tag and push without creating the GitHub release",
    )
    args = parser.parse_args(argv)

    if bool(args.version) == bool(args.bump):
        parser.error("pass either a version or --bump, not both")

    initial = INIT.read_text()
    changelog = CHANGELOG.read_text()
    current = read_version(initial)
    version = args.version or bump_version(current, args.bump)
    if parse_version(version) <= parse_version(current):
        raise ReleaseError(f"{version} must be greater than the current {current}")

    date = datetime.date.today().isoformat()
    updated_init = replace_version(initial, version)
    updated_changelog = update_changelog(changelog, version, date)

    if args.dry_run:
        print(f"would release {current} -> {version} on {date}")
        start = updated_changelog.index(f"## [{version}]")
        end = updated_changelog.find("\n## [", start)
        print(updated_changelog[start:end].rstrip())
        return 0

    ensure_release_branch(version)
    if not args.no_checks:
        run_gate()

    INIT.write_text(updated_init)
    CHANGELOG.write_text(updated_changelog)
    print(f"Updated {INIT.relative_to(ROOT)} and {CHANGELOG.relative_to(ROOT)}.")

    if not args.no_checks:
        try:
            build_artifacts()
        except ReleaseError:
            print(
                "Release files are left modified; restore them with:\n"
                f"  git checkout -- {INIT.relative_to(ROOT)} "
                f"{CHANGELOG.relative_to(ROOT)}"
            )
            raise

    commit_and_push(version)

    if args.no_publish:
        print(f"Pushed v{version}; create the GitHub release when ready.")
        return 0

    publish_release(version)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ReleaseError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
