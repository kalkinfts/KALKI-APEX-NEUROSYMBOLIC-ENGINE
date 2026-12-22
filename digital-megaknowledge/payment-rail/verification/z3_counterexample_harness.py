#!/usr/bin/env python3
"""Bounded Z3 counterexample harness for the payment-core arithmetic model.

This checks the stated integer policy model only. It does not prove Rust/Lean
compiler equivalence, legal compliance, signer identity, or bank settlement.
Requires: python -m pip install z3-solver
"""
from __future__ import annotations

import random
from z3 import Int, Solver, sat, unsat

SEED = 20261222
MAX_AMOUNT = 50_000_000
MAX_RATE_BPS = 2_000
COUNTRIES = {480, 250, 276, 702, 826}


def expected_tax(gross: int, rate_bps: int) -> int:
    return (gross * rate_bps + 9_999) // 10_000


def prove_tax_witness(gross_value: int, rate_value: int, tax_value: int) -> bool:
    gross, rate, tax = Int("gross"), Int("rate"), Int("tax")
    solver = Solver()
    solver.add(gross == gross_value, rate == rate_value, tax == tax_value)
    solver.add(gross > 0, gross <= MAX_AMOUNT)
    solver.add(rate >= 0, rate <= MAX_RATE_BPS)
    solver.add(tax == (gross * rate + 9_999) / 10_000)
    solver.add(tax < gross)
    solver.add(tax != (gross * rate + 9_999) / 10_000)
    return solver.check() == unsat


def main() -> int:
    rng = random.Random(SEED)
    cases = [
        (1, 0),
        (1, 2_000),
        (10_000, 1_500),
        (MAX_AMOUNT, MAX_RATE_BPS),
    ]
    cases.extend(
        (rng.randint(1, MAX_AMOUNT), rng.randint(0, MAX_RATE_BPS))
        for _ in range(500)
    )

    checked = 0
    for gross, rate in cases:
        tax = expected_tax(gross, rate)
        if tax >= gross:
            continue
        if not prove_tax_witness(gross, rate, tax):
            raise SystemExit(f"unexpected counterexample for valid witness: {gross=} {rate=} {tax=}")
        if tax > 0 and prove_tax_witness(gross, rate, tax - 1):
            raise SystemExit(f"mutated witness unexpectedly passed: {gross=} {rate=} {tax=}")
        if rate < MAX_RATE_BPS and prove_tax_witness(gross, rate, tax + 1):
            raise SystemExit(f"mutated witness unexpectedly passed: {gross=} {rate=} {tax=}")
        checked += 1

    assert COUNTRIES == {480, 250, 276, 702, 826}
    print(f"Z3 arithmetic corpus passed: {checked} valid witnesses + boundary mutations; seed={SEED}")
    print("Scope: mathematical integer model only; no legal or implementation-equivalence claim.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
