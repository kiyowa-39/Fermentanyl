# Docker

The repository ships a small `Dockerfile` for running `ferm` without touching a
local Python environment. The image is built from `python:3.12-slim`, installs
the package from source, drops to a non-root user and uses `ferm` as its
entrypoint.

## Build and run

```bash
docker build -t fermentanyl .
docker run --rm fermentanyl --help
docker run --rm fermentanyl corpus
docker run --rm -v "$PWD:/work" fermentanyl solve /work/challenge.txt
```

Mount a host directory when you need challenge files. The container's working
directory is `/opt/fermentanyl`; use absolute paths for mounted data.

## Optional extras

Pass `FERMENTANYL_EXTRAS` as a build argument to install any combination of the
optional dependency groups:

```bash
docker build -t fermentanyl:lattice \
  --build-arg FERMENTANYL_EXTRAS=fast,lattice .
docker run --rm fermentanyl:lattice corpus --strict
```

The available extras are `fast` (`gmpy2`), `lattice` (`fpylll`), `symbolic`
(`z3-solver`), `flint` (`python-flint`) and `gcm` (`galois`). They are documented
in the [README](../README.md#optional-dependencies).

## What is in the image

- The `ferm` console script and the `fermentanyl` package.
- The regression corpus under `/opt/fermentanyl/corpus`, so
  `docker run --rm fermentanyl corpus` is a quick health check.
- No test suite, docs or benchmarks; `.dockerignore` keeps the image small.

## Notes

- The image runs as UID `10001`; mounted files must be readable by that user.
- There is no network access requirement at runtime. Builds need network access
  to fetch the base image and Python dependencies.
- The default image does not include SageMath. `mov_attack` needs a Sage binary
  on `PATH`; build a derived image if you need it.
