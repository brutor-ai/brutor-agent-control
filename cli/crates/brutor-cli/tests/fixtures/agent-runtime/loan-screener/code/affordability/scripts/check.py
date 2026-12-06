"""Affordability check: repayment at the reference rate against income."""

import json
import sys

REFERENCE_RATE = 0.089
TERM_YEARS = 5
MAX_SHARE = 0.35


def verdict(income: float, amount: float) -> str:
    annual = amount * REFERENCE_RATE / (1 - (1 + REFERENCE_RATE) ** -TERM_YEARS)
    return "affordable" if income > 0 and annual <= MAX_SHARE * income else "unaffordable"


if __name__ == "__main__":
    args = json.load(sys.stdin)
    json.dump({"verdict": verdict(float(args["income"]), float(args["amount"]))}, sys.stdout)
