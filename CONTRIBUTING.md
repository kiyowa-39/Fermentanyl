# Contributing to fermentanyl

Thanks for helping improve the toolkit. Bug reports, new attacks, better
docstrings, and additional tests are all welcome.

## Development setup

The project targets Python 3.10+ and uses a `src/` layout.

```bash
git clone https://github.com/kiyowa-39/fermentanyl.git
cd fermentanyl
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

If you use [uv](https://docs.astral.sh/uv/):

```bash
uv venv
uv pip install -e ".[dev]"
```

## Checks

Run the same checks as CI before opening a pull request:

```bash
ruff check src tests
ruff format --check src tests
pytest
pytest --doctest-modules src/fermentanyl
```

The test suite must pass without optional dependencies installed. If you add a
feature that needs `gmpy2` or `fpylll`, keep a pure-Python or
`MissingDependencyError` path and test both branches where practical.

## Guidelines

- Every public function needs a docstring covering the concept, arguments,
  return value, and a runnable example. Examples are checked by
  `pytest --doctest-modules`.
- Attacks that need a live challenge take a plain Python callable. Do not
  require a custom protocol class.
- Raise `AttackNotApplicable` when the input does not satisfy an attack's
  preconditions. Do not return a silently wrong result.
- Raise `MissingDependencyError` with an install hint when an optional package
  is required.
- Add tests for both successful attacks and expected failure modes.
- Keep the public API practical and the implementation readable. Prefer a
  straightforward attack over an over-general framework.

## Documentation

Add or update the relevant page under `docs/` and the function table in
`README.md` when you add a public API. Keep examples copy-pasteable.

## Releasing

Releases are published from GitHub Actions using PyPI trusted publishing.

1. Update `CHANGELOG.md`.
2. Bump `__version__` in `src/fermentanyl/__init__.py` (the version is read from
   that file by hatchling).
3. Run the full check suite and build locally:

   ```bash
   python -m build
   twine check dist/*
   ```

4. Tag the release (`git tag vX.Y.Z && git push --tags`) and publish a GitHub
   release. The `Publish` workflow builds the sdist and wheel, runs
   `twine check`, and uploads to PyPI.

PyPI must have a trusted publisher configured for the repository, the `pypi`
environment, and the `release.yml` workflow before the first automated release.
