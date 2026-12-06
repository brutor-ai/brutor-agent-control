---
name: affordability
description: Checks whether a requested consumer loan amount is affordable for an applicant's income at the reference rate.
license: Apache-2.0
compatibility: Python 3 standard library only; no network access
---

# Affordability

Run `scripts/check.py` with a JSON object `{"income": <annual income>, "amount": <loan amount>}` on
standard input. It prints `{"verdict": "affordable"}` when the annual repayment of a five-year
annuity at the reference rate is at most 35% of the income, otherwise `{"verdict": "unaffordable"}`.
