import re

import pytest

from fermentanyl.flags import DEFAULT_PATTERN, find_flags, first_flag, has_flag


def test_default_flags_preserve_order_and_drop_duplicates():
    text = "noise flag{one} CTF{two} picoCTF{three} again flag{one}"
    assert find_flags(text) == ["flag{one}", "CTF{two}", "picoCTF{three}"]
    assert DEFAULT_PATTERN


def test_default_pattern_is_case_insensitive():
    assert find_flags("FLAG{uppercase}") == ["FLAG{uppercase}"]
    assert find_flags("ctf{lowercase}") == ["ctf{lowercase}"]


def test_custom_prefixes_and_patterns():
    assert find_flags("HTB{wine}", prefixes=["HTB"], include_defaults=False) == [
        "HTB{wine}"
    ]
    assert find_flags(
        "x KEY=abc123 y",
        patterns=[r"KEY=\w+"],
        include_defaults=False,
    ) == ["KEY=abc123"]
    assert find_flags("A+B{literal}", prefixes=["A+B"], include_defaults=False) == [
        "A+B{literal}"
    ]


def test_custom_patterns_are_returned_in_document_order():
    text = "b=2 then a=1"
    patterns = [r"a=\d+", r"b=\d+"]
    assert find_flags(text, patterns=patterns, include_defaults=False) == [
        "b=2",
        "a=1",
    ]


def test_bytes_and_helpers():
    assert find_flags(b"xx flag{bytes}") == ["flag{bytes}"]
    assert first_flag("first flag{one} flag{two}") == "flag{one}"
    assert first_flag("nothing") is None
    assert has_flag("the answer is CTF{grapes}")
    assert not has_flag("the answer is 42")


def test_invalid_arguments():
    with pytest.raises(re.error):
        find_flags("x", patterns=["("])
    with pytest.raises(ValueError):
        find_flags("x", patterns=[""])
    with pytest.raises(ValueError):
        find_flags("x", include_defaults=False)
    with pytest.raises(TypeError):
        find_flags(123)  # type: ignore[arg-type]
