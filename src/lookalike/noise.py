"""Exact random noise for the anonymity guarantee (``lookalike.guarantee``).

The guarantee is a statement about probabilities, so the noise must have
exactly the distribution the proof assumes. Noise computed with floating-point
numbers does not: which results are possible at all then depends on the true
count, and that can give it away (Mironov, 2012). Everything here works on
whole numbers and draws nothing but uniform whole numbers, following Canonne,
Kamath and Steinke, "The Discrete Gaussian for Differential Privacy" (2020),
algorithms 1 and 2.
"""

from __future__ import annotations

from fractions import Fraction


def _bernoulli_exp_small(rng, num: int, den: int) -> bool:
    """True with probability exp(-num/den), for 0 <= num/den <= 1."""
    k = 1
    while rng.randrange(den * k) < num:
        k += 1
    return k % 2 == 1


def bernoulli_exp(rng, num: int, den: int) -> bool:
    """True with probability exactly exp(-num/den), for num/den >= 0."""
    while num > den:
        if not _bernoulli_exp_small(rng, 1, 1):
            return False
        num -= den
    return _bernoulli_exp_small(rng, num, den)


def discrete_laplace(rng, scale: Fraction) -> int:
    """A whole number x drawn with probability proportional to exp(-|x| / scale).

    Added to a count that one record can change by at most 1, it makes the
    result (1/scale)-differentially private.
    """
    t, s = scale.numerator, scale.denominator
    while True:
        u = rng.randrange(t)
        if not _bernoulli_exp_small(rng, u, t):
            continue
        v = 0
        while _bernoulli_exp_small(rng, 1, 1):
            v += 1
        y = (u + t * v) // s
        negative = rng.randrange(2)
        if negative and y == 0:
            continue  # zero must not be counted twice
        return -y if negative else y
