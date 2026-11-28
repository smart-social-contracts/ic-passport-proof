"""Run the Python verifier natively (CPython on the host) on the harness's JSON: correctness and wall time per phase."""
import sys, time, json
sys.path.insert(0, sys.argv[1])
import groth16
for path in sys.argv[2:]:
    marks = []; t0 = time.perf_counter()
    def timer(name, t0=[t0]):
        now = time.perf_counter(); marks.append((name, round(now - t0[0], 3))); t0[0] = now
    ok = groth16.verify_json(open(path).read(), timer)
    j = json.loads(open(path).read()); j["pubs"][0] = str(int(j["pubs"][0]) + 1)
    bad = groth16.verify_json(json.dumps(j))
    print(path.split('/')[-1], "ok", ok, "tampered", bad, marks, "total", round(sum(m[1] for m in marks), 3), "s")
