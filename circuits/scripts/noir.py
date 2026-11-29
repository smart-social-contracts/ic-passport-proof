"""Run the pinned nargo and bb (both on PATH) on the circuits of this directory."""
import pathlib
import re
import subprocess

CIRCUITS = pathlib.Path(__file__).resolve().parents[1]
TARGET = CIRCUITS / "target"


class CircuitRejected(Exception):
    """The inputs do not satisfy the circuit. The message is nargo's, with the failed assertion."""


def circuit_ids():
    """The circuits of this workspace: the packages under bin/, sorted."""
    workspace = (CIRCUITS / "Nargo.toml").read_text()
    return sorted(path.name for path in (CIRCUITS / "bin").iterdir() if '"bin/%s"' % path.name in workspace)


def _run(command):
    return subprocess.run(command, cwd=CIRCUITS, capture_output=True, text=True)


def _toml_value(value):
    if isinstance(value, (bytes, bytearray)):
        return "[" + ", ".join(str(byte) for byte in value) + "]"
    if isinstance(value, list):
        return "[" + ", ".join('"%d"' % item for item in value) + "]"
    return '"%s"' % value


def to_toml(inputs):
    """A Prover.toml: integers and strings as strings, byte strings as arrays, lists of integers as arrays."""
    return "".join("%s = %s\n" % (name, _toml_value(value)) for name, value in inputs.items())


def execute(circuit_id, inputs, witness=None):
    """Solve the circuit for `inputs` and return its return values as a list of integers.

    The witness goes to target/<witness>.gz (default: the circuit id). Raises CircuitRejected if an assertion
    of the circuit fails.
    """
    (CIRCUITS / "bin" / circuit_id / "Prover.toml").write_text(to_toml(inputs))
    done = _run(["nargo", "execute", "--package", circuit_id, witness or circuit_id])
    if done.returncode != 0:
        raise CircuitRejected(done.stderr)
    output = re.search(r"Circuit output: (.*)", done.stdout)
    return [int(value, 16) for value in re.findall(r"0x[0-9a-f]+", output.group(1))] if output else []


def _bb(*arguments):
    done = _run(["bb", *arguments])
    if done.returncode != 0:
        raise RuntimeError("bb %s failed:\n%s" % (arguments[0], done.stderr))


def verification_key(circuit_id):
    """The path of the circuit's verification key for `-t evm` proofs, rewritten when the circuit was recompiled."""
    artifact = TARGET / (circuit_id + ".json")
    directory = TARGET / "vk" / circuit_id
    key = directory / "vk"
    if not key.exists() or key.stat().st_mtime < artifact.stat().st_mtime:
        directory.mkdir(parents=True, exist_ok=True)
        _bb("write_vk", "-t", "evm", "-b", str(artifact), "-o", str(directory))
    return key


class Proof:
    """A proof and its public inputs (32-byte big-endian words), as `bb prove` writes them."""

    def __init__(self, directory):
        self.proof = (directory / "proof").read_bytes()
        self.public_inputs = (directory / "public_inputs").read_bytes()


def prove(circuit_id, directory, witness=None):
    """Prove the last executed witness with the Keccak transcript the canister verifies (`bb prove -t evm`).

    Writes `proof` and `public_inputs` into `directory`, checks them with `bb verify` and returns them.
    """
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    key = str(verification_key(circuit_id))
    _bb(
        "prove", "-t", "evm", "-b", str(TARGET / (circuit_id + ".json")),
        "-w", str(TARGET / ((witness or circuit_id) + ".gz")), "-k", key, "-o", str(directory),
    )  # fmt: skip
    _bb("verify", "-t", "evm", "-k", key, "-p", str(directory / "proof"), "-i", str(directory / "public_inputs"))
    return Proof(directory)


def verifier_accepts(key, proof, public_inputs):
    """Whether the verifier crate the canister uses (circuits/verifier-check) accepts a proof. Takes the paths
    of the verification key, the proof and its public inputs; builds the crate on first use (needs cargo)."""
    manifest = str(CIRCUITS / "verifier-check" / "Cargo.toml")
    command = ["cargo", "run", "--quiet", "--release", "--locked", "--manifest-path", manifest, "--"]
    done = subprocess.run(command + [str(key), str(proof), str(public_inputs)], capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise RuntimeError("verifier-check failed to run:\n" + done.stderr)
    return done.returncode == 0
