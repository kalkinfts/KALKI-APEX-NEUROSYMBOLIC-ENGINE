"""Bounded PCSE policy checker.

Checks every admitted prefix in a bounded sequence against the policy predicate.
UNSAT is evidence only for the selected bound and assumptions; it is not an
unbounded proof of the Rust service, PostgreSQL isolation, legal compliance,
or arbitrary SMTP traffic.
"""
from z3 import And, If, Int, Or, Solver, Sum, sat, unsat


def check_bounded_sequence(k: int = 8) -> None:
    threshold = 1_000_000
    rolling_cap = 5_000_000
    vat_bps = 1_500
    solver = Solver()

    amounts = [Int(f"amount_{i}") for i in range(k)]
    signer_counts = [Int(f"signers_{i}") for i in range(k)]
    taxes = [Int(f"tax_{i}") for i in range(k)]
    nonces = [Int(f"nonce_{i}") for i in range(k)]
    times = [Int(f"time_{i}") for i in range(k)]

    # All bounded events occur inside one common 24-hour window. A separate
    # database test verifies the SQL window predicate and row-lock primitive.
    for i in range(k):
        solver.add(amounts[i] > 0, amounts[i] <= 2_000_000)
        solver.add(signer_counts[i] >= 0, signer_counts[i] <= 3)
        solver.add(nonces[i] == i + 1)
        solver.add(times[i] >= 0, times[i] <= 86_400_000)
        if i > 0:
            solver.add(times[i] >= times[i - 1])
        solver.add(taxes[i] == (amounts[i] * vat_bps + 9_999) / 10_000)
        solver.add(taxes[i] >= 0, taxes[i] < amounts[i])

    # Prefix state is the exact sum of all previous active reservations.
    prefixes = []
    for i in range(k):
        prefix = Sum(amounts[: i + 1])
        prefixes.append(prefix)
        required = If(prefix >= threshold, 2, 1)
        solver.add(signer_counts[i] >= required)
        solver.add(prefix <= rolling_cap)

    # Attack goal: any prefix crosses the threshold without the required
    # approvals, exceeds the rolling cap, or under-withholds tax in aggregate.
    bypasses = [
        And(prefixes[i] >= threshold, signer_counts[i] < 2)
        for i in range(k)
    ]
    cap_bypass = [prefixes[i] > rolling_cap for i in range(k)]
    aggregate_tax_leak = Sum(taxes) < (Sum(amounts) * vat_bps) / 10_000
    solver.add(Or(*bypasses, *cap_bypass, aggregate_tax_leak))

    result = solver.check()
    if result == sat:
        raise SystemExit(f"COUNTEREXAMPLE FOUND: {solver.model()}")
    if result != unsat:
        raise SystemExit(f"INCONCLUSIVE: solver returned {result}")
    print(f"BOUNDED CHECK PASS: no violating admitted prefix for k={k}")


if __name__ == "__main__":
    check_bounded_sequence()
