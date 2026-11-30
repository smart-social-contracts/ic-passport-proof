"""Tests of the scripts of build/ that need no container:  python3 -m unittest discover -s build -p 'test_*.py'"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import sbom  # noqa: E402

CLASSPATH = """
releaseRuntimeClasspath - Runtime classpath of '/release'.
+--- org.jetbrains.kotlin:kotlin-stdlib:2.2.21
|    \\--- org.jetbrains:annotations:13.0
+--- project :core
|    +--- org.jmrtd:jmrtd:0.8.10
|    |    +--- org.bouncycastle:bcprov-jdk18on:1.80 -> 1.87
|    |    \\--- org.bouncycastle:bcutil-jdk18on:1.87 (*)
|    \\--- org.jetbrains.kotlin:kotlin-bom:2.2.21 (c)
\\--- net.sf.scuba:scuba-sc-android:0.1.0
"""


def apk_with(files):
    path = tempfile.NamedTemporaryFile(suffix=".apk", delete=False).name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        for name, size in files.items():
            archive.writestr(name, b"x" * size)
    return path


class RuntimeClasspathTest(unittest.TestCase):
    def test_reads_the_resolved_version_and_skips_projects_and_constraints(self):
        self.assertEqual(sbom.runtime_coordinates(CLASSPATH), {
            ("org.jetbrains.kotlin", "kotlin-stdlib", "2.2.21"),
            ("org.jetbrains", "annotations", "13.0"),
            ("org.jmrtd", "jmrtd", "0.8.10"),
            ("org.bouncycastle", "bcprov-jdk18on", "1.87"),
            ("org.bouncycastle", "bcutil-jdk18on", "1.87"),
            ("net.sf.scuba", "scuba-sc-android", "0.1.0"),
        })


class SbomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["SOURCE_DATE_EPOCH"] = "1764380000"
        cls.apk = apk_with({"classes.dex": 10})
        cls.document = sbom.build_sbom(cls.apk, "0.1.0-test", sbom.runtime_coordinates(CLASSPATH))

    def test_one_component_per_gradle_dependency(self):
        gradle = [c for c in self.document["components"] if c.get("purl", "").startswith("pkg:maven/")]
        self.assertEqual(len(gradle), len(re.findall("<component ", (REPO / "app/gradle/verification-metadata.xml").read_text())))

    def test_every_component_is_named_and_hashed_or_pinned_by_a_commit(self):
        for component in self.document["components"]:
            pinned = component.get("hashes") or any(p["name"] == "ipp:git-commit" for p in component.get("properties", []))
            self.assertTrue(component["name"] and pinned, component["bom-ref"])
            for digest in component.get("hashes", []):
                self.assertRegex(digest["content"], "^[0-9a-f]{64}$")

    def test_scope_follows_the_runtime_classpath(self):
        scopes = {c["bom-ref"]: c["scope"] for c in self.document["components"] if "purl" in c and c["purl"].startswith("pkg:maven/")}
        self.assertEqual(scopes["pkg:maven/org.jmrtd/jmrtd@0.8.10"], "required")
        self.assertEqual(scopes["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87"], "required")
        self.assertEqual(scopes["pkg:maven/com.android/zipflinger@8.13.2"], "excluded")

    def test_covers_the_prover_the_circuits_the_srs_and_the_toolchain(self):
        names = {c["name"] for c in self.document["components"]}
        for name in ("aztec-packages", "acvm", "bn254_g1.dat", "bn254_g2.dat", "poseidon", "Android NDK", "Rust", "nargo", "Barretenberg bb", "openjpeg"):
            self.assertIn(name, names)

    def test_same_commit_same_bytes(self):
        again = sbom.build_sbom(self.apk, "0.1.0-test", sbom.runtime_coordinates(CLASSPATH))
        self.assertEqual(json.dumps(again, sort_keys=True), json.dumps(self.document, sort_keys=True))


class ApkSizeTest(unittest.TestCase):
    def test_groups_the_parts_and_accounts_for_every_byte(self):
        apk = apk_with({
            "lib/arm64-v8a/libippprover.so": 100, "lib/arm64-v8a/libtesseract.so": 50, "assets/srs/bn254_g1.dat": 400,
            "assets/circuits/a.json": 30, "assets/circuits/b.json": 20, "assets/tessdata/mrz.traineddata": 10,
            "classes.dex": 60, "AndroidManifest.xml": 5,
        })
        output = subprocess.run([sys.executable, "-I", str(HERE / "apk-size.py"), apk], check=True, capture_output=True, text=True).stdout
        self.assertRegex(output, r"compiled circuits \(assets/circuits\) \| 2 \|")
        self.assertRegex(output, r"prover library \(libippprover.so\) \| 1 \|")
        size = pathlib.Path(apk).stat().st_size
        self.assertIn("(%d bytes)" % size, output)


class LgplSourcesTest(unittest.TestCase):
    def test_every_pinned_jar_is_a_dependency_of_the_apk(self):
        metadata = (REPO / "app/gradle/verification-metadata.xml").read_text()
        pins = [line.split() for line in (HERE / "lgpl-sources.lock").read_text().splitlines() if line and not line.startswith("#")]
        self.assertGreaterEqual(len(pins), 4)
        for path, digest in pins:
            *group, artifact, version, _ = path.split("/")
            self.assertIn('<component group="%s" name="%s" version="%s">' % (".".join(group), artifact, version), metadata)
            self.assertRegex(digest, "^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
