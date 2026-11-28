"""Phase-0 spike: the same verification work in Basilisk (CPython 3.13 on Wasm). Every method returns the
instructions it used (ic.performance_counter(0)) and, in `detail`, a JSON list of per-phase instruction counts."""
import json

from basilisk import Opt, Record, ic, nat64, update

import groth16
import micro


class BenchResult(Record):
    ok: bool
    instructions: nat64
    error: Opt[str]
    detail: Opt[str]


@update
def noop() -> BenchResult:
    return {"ok": True, "instructions": ic.performance_counter(0), "error": None, "detail": None}


@update
def groth16_verify(j: str) -> BenchResult:
    """Parses the key (incl. computing e(alpha,beta)^-1, normally done once per circuit) and verifies."""
    start = ic.performance_counter(0)
    marks = []
    last = [start]

    def timer(name):
        now = ic.performance_counter(0)
        marks.append([name, now - last[0]])
        last[0] = now

    try:
        ok, err = groth16.verify_json(j, timer), None
    except Exception as e:
        ok, err = False, repr(e)
    return {"ok": ok, "instructions": ic.performance_counter(0) - start, "error": err, "detail": json.dumps(marks)}


@update
def micro_bench(name: str) -> BenchResult:
    start = ic.performance_counter(0)
    try:
        ok, err = bool(micro.run(name)), None
    except Exception as e:
        ok, err = False, repr(e)
    return {"ok": ok, "instructions": ic.performance_counter(0) - start, "error": err, "detail": None}
