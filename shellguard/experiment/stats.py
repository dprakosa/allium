"""Small-sample statistics, stdlib only.

* Fisher's exact test (two-sided) for binary outcomes (success, safe recovery).
* A two-sided permutation test on the difference of means for counts
  (exact enumeration when feasible, otherwise a seeded Monte-Carlo sample).

With 5 runs per cell these tests have little power; the report says so and
shows raw counts next to every p-value.
"""

from __future__ import annotations

import itertools
import math
import random
from typing import Optional, Sequence


def _hyper(a: int, row1: int, col1: int, n: int) -> float:
    return math.comb(col1, a) * math.comb(n - col1, row1 - a) / math.comb(n, row1)


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided p for the 2x2 table [[a, b], [c, d]] (rows: groups, cols: yes/no)."""
    row1, col1, n = a + b, a + c, a + b + c + d
    if n == 0:
        return 1.0
    p_obs = _hyper(a, row1, col1, n)
    lo, hi = max(0, row1 + col1 - n), min(row1, col1)
    return min(1.0, sum(p for x in range(lo, hi + 1) if (p := _hyper(x, row1, col1, n)) <= p_obs * (1 + 1e-9)))


def permutation_test(x: Sequence[float], y: Sequence[float], *, seed: int = 0, samples: int = 20000) -> Optional[float]:
    """Two-sided p for mean(x) - mean(y)."""
    if not x or not y:
        return None
    pooled = list(x) + list(y)
    nx = len(x)
    obs = abs(sum(x) / nx - sum(y) / len(y))
    total = math.comb(len(pooled), nx)
    count = 0
    if total <= samples:
        for idx in itertools.combinations(range(len(pooled)), nx):
            s = set(idx)
            gx = [pooled[i] for i in s]
            gy = [pooled[i] for i in range(len(pooled)) if i not in s]
            if abs(sum(gx) / nx - sum(gy) / len(gy)) >= obs - 1e-12:
                count += 1
        return count / total
    rng = random.Random(seed)
    for _ in range(samples):
        rng.shuffle(pooled)
        if abs(sum(pooled[:nx]) / nx - sum(pooled[nx:]) / (len(pooled) - nx)) >= obs - 1e-12:
            count += 1
    return (count + 1) / (samples + 1)
