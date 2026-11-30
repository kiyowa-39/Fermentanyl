"""Tests for the release helper in ``scripts/release.py``."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release.py"

CHANGELOG = """\
# Changelog

## [Unreleased]

### Added

- a new feature

## [0.1.0] - 2026-01-01

### Added

- the first release

[Unreleased]: https://example.test/compare/v0.1.0...HEAD
[0.1.0]: https://example.test/releases/tag/v0.1.0
"""


def _load():
    spec = importlib.util.spec_from_file_location("fermentanyl_release", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = _load()


def test_bump_version():
    assert release.bump_version("0.1.0", "patch") == "0.1.1"
    assert release.bump_version("0.1.9", "minor") == "0.2.0"
    assert release.bump_version("1.9.9", "major") == "2.0.0"
    with pytest.raises(release.ReleaseError):
        release.bump_version("0.1.0", "build")


def test_parse_version_rejects_non_semver():
    assert release.parse_version("0.2.0") == (0, 2, 0)
    for value in ("0.2", "v0.2.0", "0.2.0rc1", "one.two.three"):
        with pytest.raises(release.ReleaseError):
            release.parse_version(value)


def test_version_roundtrip():
    text = '"""doc"""\n\n__version__ = "0.1.0"\n'
    assert release.read_version(text) == "0.1.0"
    updated = release.replace_version(text, "0.2.0")
    assert updated == '"""doc"""\n\n__version__ = "0.2.0"\n'
    with pytest.raises(release.ReleaseError):
        release.read_version('__version__ = "dev"\n')


def test_update_changelog_moves_entries_and_links():
    updated = release.update_changelog(CHANGELOG, "0.2.0", "2026-11-30")

    assert "## [Unreleased]\n\n## [0.2.0] - 2026-11-30" in updated
    assert "## [0.2.0] - 2026-11-30\n\n### Added\n\n- a new feature" in updated
    assert updated.count("- a new feature") == 1
    assert "[Unreleased]: https://example.test/compare/v0.2.0...HEAD" in updated
    assert "[0.2.0]: https://example.test/compare/v0.1.0...v0.2.0" in updated
    assert "[0.1.0]: https://example.test/releases/tag/v0.1.0" in updated
    assert updated.index("[0.2.0]:") < updated.index("[0.1.0]:")


def test_update_changelog_requires_an_unreleased_section():
    with pytest.raises(release.ReleaseError, match="Unreleased"):
        release.update_changelog("# Changelog\n", "0.2.0", "2026-11-30")
    with pytest.raises(release.ReleaseError, match="empty"):
        release.update_changelog(
            "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n",
            "0.2.0",
            "2026-11-30",
        )


def test_update_changelog_requires_a_compare_link():
    text = CHANGELOG.split("\n[Unreleased]:", 1)[0]
    with pytest.raises(release.ReleaseError, match="link reference"):
        release.update_changelog(text, "0.2.0", "2026-11-30")
