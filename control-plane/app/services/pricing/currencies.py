# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The currencies a price table may be declared in: ISO 4217 List One (current
currency and funds codes), each with its minor-unit exponent.

Maintained here, in code, not read from outside. The list is ISO 4217 as
amended up to 2026: the codes withdrawn by then are left out (HRK, SLL,
ZWL, ANG, BGN, CUC, among others), and so are the codes ISO lists without a
minor unit (the precious metals XAU, XAG, XPD, XPT, the bond units XBA to
XBD, XDR, XSU, XUA) and the codes that name no currency (XTS for testing,
XXX for no currency). A price must have a definite smallest unit.

The exponent says how many decimal places the currency's minor unit has
(USD 2: cents; JPY 0; KWD 3; CLF 4). A declared price may carry four more
decimal places than that: USD and EUR six (a micro-dollar), JPY four, KWD
seven, CLF eight.
"""

from __future__ import annotations

from typing import Dict, List, Optional

#: ISO 4217 code -> minor-unit exponent.
ISO_4217: Dict[str, int] = {
    "AED": 2, "AFN": 2, "ALL": 2, "AMD": 2, "AOA": 2, "ARS": 2, "AUD": 2, "AWG": 2,
    "AZN": 2, "BAM": 2, "BBD": 2, "BDT": 2, "BHD": 3, "BIF": 0, "BMD": 2, "BND": 2,
    "BOB": 2, "BOV": 2, "BRL": 2, "BSD": 2, "BTN": 2, "BWP": 2, "BYN": 2, "BZD": 2,
    "CAD": 2, "CDF": 2, "CHE": 2, "CHF": 2, "CHW": 2, "CLF": 4, "CLP": 0, "CNY": 2,
    "COP": 2, "COU": 2, "CRC": 2, "CUP": 2, "CVE": 2, "CZK": 2, "DJF": 0, "DKK": 2,
    "DOP": 2, "DZD": 2, "EGP": 2, "ERN": 2, "ETB": 2, "EUR": 2, "FJD": 2, "FKP": 2,
    "GBP": 2, "GEL": 2, "GHS": 2, "GIP": 2, "GMD": 2, "GNF": 0, "GTQ": 2, "GYD": 2,
    "HKD": 2, "HNL": 2, "HTG": 2, "HUF": 2, "IDR": 2, "ILS": 2, "INR": 2, "IQD": 3,
    "IRR": 2, "ISK": 0, "JMD": 2, "JOD": 3, "JPY": 0, "KES": 2, "KGS": 2, "KHR": 2,
    "KMF": 0, "KPW": 2, "KRW": 0, "KWD": 3, "KYD": 2, "KZT": 2, "LAK": 2, "LBP": 2,
    "LKR": 2, "LRD": 2, "LSL": 2, "LYD": 3, "MAD": 2, "MDL": 2, "MGA": 2, "MKD": 2,
    "MMK": 2, "MNT": 2, "MOP": 2, "MRU": 2, "MUR": 2, "MVR": 2, "MWK": 2, "MXN": 2,
    "MXV": 2, "MYR": 2, "MZN": 2, "NAD": 2, "NGN": 2, "NIO": 2, "NOK": 2, "NPR": 2,
    "NZD": 2, "OMR": 3, "PAB": 2, "PEN": 2, "PGK": 2, "PHP": 2, "PKR": 2, "PLN": 2,
    "PYG": 0, "QAR": 2, "RON": 2, "RSD": 2, "RUB": 2, "RWF": 0, "SAR": 2, "SBD": 2,
    "SCR": 2, "SDG": 2, "SEK": 2, "SGD": 2, "SHP": 2, "SLE": 2, "SOS": 2, "SRD": 2,
    "SSP": 2, "STN": 2, "SVC": 2, "SYP": 2, "SZL": 2, "THB": 2, "TJS": 2, "TMT": 2,
    "TND": 3, "TOP": 2, "TRY": 2, "TTD": 2, "TWD": 2, "TZS": 2, "UAH": 2, "UGX": 0,
    "USD": 2, "USN": 2, "UYI": 0, "UYU": 2, "UYW": 4, "UZS": 2, "VED": 2, "VES": 2,
    "VND": 0, "VUV": 0, "WST": 2, "XAF": 0, "XCD": 2, "XCG": 2, "XOF": 0, "XPF": 0,
    "YER": 2, "ZAR": 2, "ZMW": 2, "ZWG": 2,
}

#: The currency every amount is charged, budgeted and recorded in.
BILLING_CURRENCY = "USD"

#: A declared price may carry this many more decimal places than its
#: currency's minor unit: a micro-dollar is a ten-thousandth of a cent.
EXTRA_DECIMALS = 4


def is_currency(code: object) -> bool:
    """Whether `code` is a currency a price may be declared in (exact, upper case)."""
    return isinstance(code, str) and code in ISO_4217


def exponent(code: str) -> int:
    """The minor-unit exponent of `code` (a code `is_currency` accepts)."""
    return ISO_4217[code]


def max_decimals(code: str) -> int:
    """The most decimal places a price declared in `code` may carry."""
    return ISO_4217[code] + EXTRA_DECIMALS


def listed() -> List[Dict[str, object]]:
    """Every currency, sorted by code, with its exponent and the decimals a price may carry."""
    return [
        {"code": code, "minor_unit": exp, "max_decimals": exp + EXTRA_DECIMALS}
        for code, exp in sorted(ISO_4217.items())
    ]


def normalised_code(code: object) -> Optional[str]:
    """`code` when it is a listed currency, else None (no case folding: `eur` is not a code)."""
    return code if is_currency(code) else None


__all__ = [
    "BILLING_CURRENCY",
    "EXTRA_DECIMALS",
    "ISO_4217",
    "exponent",
    "is_currency",
    "listed",
    "max_decimals",
    "normalised_code",
]
