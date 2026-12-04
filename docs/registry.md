# `fermentanyl.registry`

Metadata for the attacks this package ships, so the solver can choose cheap
attacks first and skip the ones it cannot run.

A registry entry is not the attack. `Attack.func` points at the module-level
function, which is what keeps it picklable for worker processes:

```python
from fermentanyl.registry import attacks, find, get

get("fermat_factor").func(1009 * 1013)   # (1009, 1013)
[(a.name, a.cost) for a in attacks()]
# [('fermat_factor', 'cheap'), ('wiener_attack', 'cheap'), ...]
```

## Version 1 catalogue

| Name | Category | Inputs | Cost | Preconditions |
| --- | --- | --- | --- | --- |
| `fermat_factor` | rsa | `n` | cheap | `n = p*q` with `\|p - q\|` small |
| `wiener_attack` | rsa | `e`, `n` | cheap | `d < n**0.25 / 3` |
| `small_e_root` | rsa | `c`, `e`, `n` | cheap | `m**e < n` |
| `common_modulus_attack` | rsa | `c1`, `e1`, `c2`, `e2`, `n` | cheap | `gcd(e1, e2) == 1` |
| `hastad_broadcast` | rsa | `c`, `e`, `n` | moderate | at least `e` ciphertexts, coprime moduli |
| `lcg_recover` | prng | `outputs` | cheap | consecutive LCG outputs |
| `mt19937_clone` | prng | `outputs` | cheap | 624 consecutive 32-bit outputs (1248 mid-cycle) |
| `mt19937_clone_partial` | prng | `outputs` | moderate | 1248 truncated outputs, one bit width |
| `mt19937_clone_z3` | prng | `outputs` | expensive | z3 installed, 1248 sparse outputs |
| `java_random_recover` | prng | `outputs` | cheap | two consecutive `nextInt()` values |
| `php_mt_rand_clone` | prng | `outputs` | moderate | 1248 consecutive `mt_rand()` values |
| `glibc_rand_recover` | prng | `outputs` | expensive | z3 installed, 100 outputs |
| `xorshift128plus_recover` | prng | `outputs` | expensive | z3 installed, three outputs |
| `seed_search` | prng | `generator`, `outputs` | expensive | small seed range |
| `mask_attack` | bruteforce | `digest`, `mask` | expensive | hashcat mask syntax |
| `rule_attack` | bruteforce | `digest`, `rules`, `wordlist` | expensive | hashcat rule syntax |
| `jwt_crack` | bruteforce | `token` | moderate | HS256/384/512 token |

Other modules are registered as their attacks get tests, not before.

## Filtering

```python
from fermentanyl.registry import find

[a.name for a in find(inputs=["n"])]
# ['fermat_factor', 'pollard_rho', 'ecm_factor', 'roca_detect']
[a.name for a in find(category="rsa", max_cost="cheap")]
# ['fermat_factor', 'wiener_attack', 'small_e_root', 'common_modulus_attack', ...]
find(available_only=True)   # drops entries whose optional deps are missing
```

`inputs` uses subset semantics: an attack is kept when *all* of its
`input_types` are present in the challenge data.

## Logical fields and parameter names

`input_types` names the *challenge* fields (`c`, `n`, `digest`, ...), while the
attack function keeps its own readable parameter names (`ciphertext`,
`modulus`, `target`, ...). `Attack.arguments` maps the two:

```python
from fermentanyl.registry import get

small_e = get("small_e_root")
small_e.input_types                 # ('c', 'e', 'n')
small_e.parameter("c")              # 'ciphertext'
small_e.parameter("n")              # 'modulus'
```

The CLI uses this mapping, so `ferm rsa --n ... --e 3 --c ...` invokes
`small_e_root(ciphertext=..., e=3, modulus=...)` instead of passing an
unexpected `c=` keyword.

## Callback-driven attacks

Attacks that need a live oracle (padding oracles, ECDSA nonce oracles, LSB
oracles) set `needs_oracle=True`. `find()` skips them by default because the
solver cannot invent a callback:

```python
from fermentanyl.registry import Attack, select

oracle_attack = Attack(
    name="padding_oracle",
    category="aes",
    func=some_module_level_function,
    summary="CBC padding oracle",
    input_types=("c",),
    needs_oracle=True,
)
select([oracle_attack])                          # []
select([oracle_attack], include_oracles=True)    # [padding_oracle]
```

## Adding an attack

1. Keep the function module-level and give it a docstring with a doctest.
2. Add an `Attack` entry to `ATTACKS` with `input_types`, `cost` and
   `preconditions`. If the function's parameter names differ from the logical
   fields, add `arguments=(("c", "ciphertext"), ...)`.
3. List optional dependencies as importable module names, e.g.
   `optional_deps=("fpylll",)`.
4. Add a known-answer test; `tests/test_registry.py` asserts that every
   registered attack has one.
