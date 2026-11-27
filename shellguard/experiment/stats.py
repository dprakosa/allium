"""Statistics for the A/B comparison, via SciPy.

* Fisher's exact test, two-sided (``scipy.stats.fisher_exact``) for binary
  outcomes: success, safe recovery.
* A two-sided permutation test on the difference of means
  (``scipy.stats.permutation_test``, independent samples) for counts. SciPy
  enumerates all permutations exactly when there are few enough; otherwise
  it draws a seeded random sample.

With few runs per cell these tests can only detect large effects; the report
shows raw counts next to every p-value.
"""

from __future__ import annotations

from typing import Optional, Sequence

import numpy as np
from scipy import stats


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided p for the 2x2 table [[a, b], [c, d]] (rows: groups, cols: yes/no)."""
    if a + b + c + d == 0:
        return 1.0
    return float(stats.fisher_exact([[a, b], [c, d]], alternative="two-sided").pvalue)


def permutation_test(x: Sequence[float], y: Sequence[float], *, seed: int = 0, samples: int = 20000) -> Optional[float]:
    """Two-sided p for mean(x) - mean(y)."""
    if not x or not y:
        return None
    xa, ya = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    if np.all(np.concatenate([xa, ya]) == xa[0]):
        return 1.0  # all values identical: no permutation can differ
    res = stats.permutation_test(
        (xa, ya), lambda u, v, axis: np.mean(u, axis=axis) - np.mean(v, axis=axis),
        permutation_type="independent", alternative="two-sided", n_resamples=samples,
        vectorized=True, random_state=seed,
    )
    return float(min(1.0, res.pvalue))
