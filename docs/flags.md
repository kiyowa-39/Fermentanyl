# `fermentanyl.flags`

Find CTF flags in text without hard-coding one event's prefix.

```python
from fermentanyl.flags import find_flags, first_flag, has_flag

find_flags("noise flag{fermenting} more CTF{wine}")
# ['flag{fermenting}', 'CTF{wine}']

find_flags("picoCTF{onion}")
# ['picoCTF{onion}']

first_flag("nothing here")       # None
has_flag("answer: CTF{grapes}")  # True
```

## Default pattern

`DEFAULT_PATTERN` matches `flag{...}`, `CTF{...}` and event prefixes that end in
`CTF`, such as `picoCTF{...}`. Matching is case-insensitive, braces may not
nest, and a flag is limited to 256 characters. The pattern is intentionally
conservative: it will not treat `myflag{...}` as a flag.

## Custom patterns and prefixes

Pass literal event prefixes with `prefixes`; they are escaped before compiling:

```python
find_flags("HTB{wine}", prefixes=["HTB"], include_defaults=False)
# ['HTB{wine}']
```

Pass full regular expressions with `patterns`. The whole match is returned, so
capturing groups do not change the result:

```python
find_flags("x KEY=abc123 y", patterns=[r"KEY=\w+"], include_defaults=False)
# ['KEY=abc123']
```

`include_defaults=False` disables the built-in pattern. `ignore_case=False`
makes every pattern case-sensitive.

## Return value and errors

`find_flags` returns distinct matches in first-seen order. Bytes input is
decoded as UTF-8 with replacement characters, so binary data never raises.
Invalid regular expressions raise `re.error`; empty patterns or prefixes raise
`ValueError`. These helpers do not prove that a match is the challenge flag —
inspect the result before submitting it.
