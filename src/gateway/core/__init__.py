"""The decision core: pure functions over immutable values.

Nothing in this package performs I/O, reads a clock, or imports anything
outside a short allowlist of standard-library modules. A test enforces that
(``tests/test_core_purity.py``), because this package is the trusted computing
base of the gateway and must stay small enough to audit by reading it.
"""
