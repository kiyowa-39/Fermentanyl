# `fermentanyl.mitm`

Generic meet-in-the-middle searches for split key spaces and subset sum.

## XOR key split

```python
from fermentanyl import mitm

left, right = mitm.meet_in_the_middle_xor(
    b"\x01\x02",
    [b"\x00\x00", b"\x10\x20"],
    [b"\x11\x22", b"\x01\x02"],
)
bytes(a ^ b for a, b in zip(left, right))   # b'\x01\x02'
```

The function builds a table of the left candidates and looks up
`target XOR right` for each right candidate. It returns `None` when no pair
matches, so a challenge script can try another candidate set safely.

## Subset sum

```python
values = [3, 34, 4, 12, 5, 2]
mitm.subset_sum_mitm(values, 9)      # [2, 4]
mitm.subset_sum_mitm(values, 99)     # None
```

The list is split in half and both halves are enumerated, reducing the search
from `O(2**n)` to roughly `O(2**(n/2))` time and memory. The default
`max_subsets=2**22` refuses instances that would exhaust memory instead of
thrashing. Negative weights are allowed; the returned subset is always
verified against the target before it is returned.

## Relation to double DES

Double DES is the canonical meet-in-the-middle attack. It lives in
[`des`](des.md) because it needs the block cipher, but the shape is the same:
store one half of the computation, scan the other half for a complementary
value.
