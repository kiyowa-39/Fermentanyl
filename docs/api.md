# `fermentanyl.api`

`fermentanyl.api` is the introspection layer behind `ferm call` and
`ferm functions`. It discovers the public functions in the library, resolves
`module.function` names and converts command-line text into annotated Python
values. It is also usable directly from Python when a script wants the same
name resolution and parsing as the CLI.

```python
from fermentanyl import api

api.modules()                       # exposed module names
specs = api.catalogue()             # every public function
specs = api.catalogue(module="rsa") # one module
specs = api.catalogue(query="fermat")

spec = api.resolve("caesar_decrypt")
spec.name                           # "classical.caesar_decrypt"
spec.usage                          # "classical.caesar_decrypt(text, shift)"

api.invoke("numtheory.modinv", ["17", "3120"])   # 2753
api.call(
    "classical.caesar_encrypt",
    options={"text": "HELLO", "shift": 3},
)                                                # "KHOOR"
```

## Catalogue

`catalogue(module=None, query=None)` returns immutable `FunctionSpec` objects
sorted by module and function name. Each spec records:

- `name` (`module.function`), `module`, `function` and `summary`
- `signature` and a compact `usage` line
- `parameters`, each a `Parameter` with `name`, `kind`, `annotation`,
  `default`, `required`, `callback` and `description`
- `returns`, the return annotation
- `as_dict()`, a JSON-safe description used by `ferm functions --json`

`resolve(name)` accepts a qualified name, a unique bare function name, and
hyphen or case variants. Ambiguous bare names list the qualified candidates;
unknown names include close matches.

`modules()` returns the exposed module names. `cli`, `registry`, `results` and
`backends` are intentionally omitted because they are implementation or
data-helper modules rather than crypto operations.

## Values

`parse_value(text, annotation)` is the converter used for CLI arguments. It
understands the explicit prefixes `hex:`, `b64:`, `b32:`, `b58:`, `str:`,
`text:`, `utf8:`, `file:` and `@path`, and it parses JSON for structured
annotations.

```python
api.parse_value("0x10", int)                 # 16
api.parse_value("hex:4142", bytes)           # b"AB"
api.parse_value("1,2,3", list[int])          # [1, 2, 3]
api.parse_value('{"a": 1}', dict[str, int])  # {"a": 1}
```

Unions are resolved by shape and explicit prefix: `hex:` selects `bytes` in
`bytes | str`, numeric text selects `int` in `int | bytes`, and plain text
selects `str` when it is available. Dataclasses accept a JSON object or
positional comma-separated fields. `Point` additionally accepts
`x,y,p,a,b`, and `EllipticCurve` accepts `p,a,b`.

## Calling

`call(spec_or_name, positional=(), options=None)` maps positional values to
parameters in signature order, coerces everything through `parse_value`, and
invokes the function. Options may use exact names or unambiguous prefixes.

```python
api.call("rsa.small_e_root", ["27", "3"])            # 3
api.call("aes.cbc_encrypt", options={"plaintext": "hi", "key": "00" * 16})
```

`invoke(name, arguments=(), options=None)` is a thin wrapper around `call`.

Functions with `Callable` parameters are rejected with a clear message because
an oracle cannot be supplied from text. Use the Python API for those attacks.
`**kwargs` functions are likewise rejected; all other public functions are
callable.

## Serialisation

`to_jsonable(value)` converts bytes to hex, paths to strings and dataclasses to
dictionaries. `format_result(value)` produces terminal-friendly output and
falls back to JSON for structured results.

```python
api.to_jsonable(b"AB")           # "4142"
api.format_result({"a": 1})      # '{"a": 1}'
```

The CLI wraps these helpers in `ferm call --json`, `--raw` and `--output`.
