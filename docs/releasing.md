# Releasing

Releases are cut from `main`, tagged `vX.Y.Z`, and uploaded to PyPI by the
[`Publish` workflow](../.github/workflows/release.yml) using PyPI trusted
publishing (OIDC). No API token is stored in the repository.

## One-time setup

Trusted publishing is configured on PyPI, not in GitHub. The first upload can
use a *pending publisher* because the project does not exist yet:

1. Sign in to PyPI and open
   [Account settings → Publishing](https://pypi.org/manage/account/publishing/).
2. Add a pending publisher with these exact values:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `fermentanyl` |
   | Owner | `kiyowa-39` |
   | Repository name | `Fermentanyl` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

3. In the GitHub repository, open **Settings → Environments** and confirm an
   environment named `pypi` exists. It is created automatically the first time
   the workflow runs; adding required reviewers there is optional.

If the project ever moves, update the publisher on PyPI before the next release;
workflow names and environments are matched literally.

## Cutting a release

From a clean, up-to-date `main` checkout:

```bash
git switch main
git pull --ff-only
python scripts/release.py --bump patch     # 0.2.0 -> 0.2.1
```

An explicit version works too:

```bash
python scripts/release.py 0.3.0
```

The script:

1. Refuses to run outside `main`, with tracked changes, behind `origin/main`, or
   when the tag already exists.
2. Runs the CI gate on the current tree.
3. Moves the `## [Unreleased]` entries under `## [X.Y.Z] - DATE`, adds a fresh
   empty `Unreleased` section, updates the compare links, and writes
   `__version__`.
4. Builds the sdist and wheel from the bumped tree and runs `twine check`. If
   this fails, the version and changelog edits are left in place for inspection
   (the script prints the restore command).
5. Commits `chore(release): vX.Y.Z`, creates an annotated tag, and pushes both.
6. Runs `gh release create vX.Y.Z --verify-tag --generate-notes`, which triggers
   the `Publish` workflow.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--dry-run` | Show the new changelog section without changing anything. |
| `--no-checks` | Skip tests, build and `twine check` (not recommended). |
| `--no-publish` | Commit, tag and push, but do not create the GitHub release. |

`--dry-run` is safe on any branch; the other paths require `main`.

## Manual release

If the script is unavailable, do the same steps by hand:

```bash
# 1. Edit src/fermentanyl/__init__.py (__version__) and CHANGELOG.md.
#    Add "## [X.Y.Z] - YYYY-MM-DD" and link references.

# 2. Run the gate.
ruff check src tests
ruff format --check src tests
pytest
pytest --doctest-modules src/fermentanyl
python -m build
twine check dist/*

# 3. Commit, tag and push.
git add src/fermentanyl/__init__.py CHANGELOG.md
git commit -m "chore(release): vX.Y.Z"
git tag -a vX.Y.Z -m vX.Y.Z
git push origin main
git push origin vX.Y.Z

# 4. Create the release (this starts the upload).
gh release create vX.Y.Z --verify-tag --generate-notes --title vX.Y.Z
```

Pushing a tag alone does **not** publish: the workflow runs when a GitHub
release is published. You can also start it from **Actions → Publish → Run
workflow** with the tag name.

## Verifying

```bash
gh run watch
pip index versions fermentanyl
python -m pip install --upgrade fermentanyl
ferm --help
```

The PyPI page is <https://pypi.org/project/fermentanyl/>. The publish job prints
the SHA-256 hash of each uploaded file.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `invalid-publisher` / OIDC error | The PyPI publisher fields do not match. Check owner, repository, `release.yml` and the `pypi` environment. |
| `400 File already exists` | That version is already on PyPI. Bump the version; uploads are immutable. |
| `tag vX.Y.Z does not match built version` | The tag and `__version__` disagree. Re-tag the commit that contains the bump. |
| Workflow did not start | A tag was pushed without a release. Publish a GitHub release or run the workflow manually. |
| `test_version_matches_installed_metadata` fails after a release | The editable install metadata still has the old version. Run `python -m pip install -e ".[dev]"`. |
| Tests pass locally but not on 3.10 | The package supports 3.10; check for syntax or typing added after that. |
| `Unrecognized options in pyproject.toml: tool.scikit-build...` | The build environment shipped an old scikit-build-core. `build-system.requires` pins `>=1.0`; clear the cache or upgrade pip. |
| `test_build_backend_reads_the_version_from_the_package` fails | `pyproject.toml`'s version provider and `src/fermentanyl/__init__.py` drifted. Fix the `input`/`regex` pair or the `__version__` line. |

## Packaging

The build backend is [scikit-build-core](https://scikit-build-core.readthedocs.io/)
(`build-backend = "scikit_build_core.build"`). Two settings in `pyproject.toml`
matter:

- `[[tool.dynamic-metadata]]` reads `__version__` from
  `src/fermentanyl/__init__.py` with the `scikit_build_core.metadata.regex`
  provider, so the copied package and the distribution metadata cannot
  disagree. `scripts/release.py` rewrites that same line; there is no second
  place to bump.
- `[tool.scikit-build] wheel.cmake = false` keeps the wheel pure Python
  (`py3-none-any`) and lets `pip install` from an sdist work without a C/C++
  toolchain. When the optional native extension (`src/fermentanyl/native/`)
  lands, its CMake target flips this to `true`; installs without a compiler
  still get the pure-Python fallback, and `tests/test_package.py` fails if the
  flag and the native sources drift apart.

`python -m build` produces the sdist and the pure wheel; the sdist keeps the
tests, docs and scripts and excludes caches and local-only files.

## Versioning

The project follows [Semantic Versioning](https://semver.org/) and
[Keep a Changelog](https://keepachangelog.com/). While the project is `0.x`,
minor releases may change the API; note any break in the changelog under
`### Changed` or `### Removed`.
