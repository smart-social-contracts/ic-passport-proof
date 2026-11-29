"""ic-passport-proof registry: the logic of the canister, without Basilisk.

Everything here runs on host CPython (3.10+) for the unit and property tests, and unchanged inside the canister
(CPython 3.13 on Wasm). `main.py` (Basilisk) only maps Candid to these functions and does the two awaits.
"""
