#!/usr/bin/env python3
"""Write the CycloneDX 1.5 SBOM of a release build, from the files that pin the build (R13, R14).

    build/sbom.py --apk <unsigned.apk> --version <versionName> [--runtime-classpath <file>] > sbom.cdx.json

Nothing is downloaded and nothing is guessed: every component comes from a file of this repository that the build
itself reads.

    app/gradle/verification-metadata.xml   Gradle dependencies, with the sha256 of each artifact
    app/prover-native/Cargo.lock           the prover's Rust crates
    app/prover-native/sources.lock         the C++ sources of the prover (Barretenberg and what it fetches)
    circuits/deps.lock                     Noir dependencies; circuits/vendor/zkpassport for the vendored libraries
    app/tools/fetch-tesseract.sh           the MRZ reader's sources and language data
    app/tools/fetch-openjpeg.sh            the photo decoder's sources (JPEG 2000)
    app/prover-native/srs.sh               the SRS
    the toolchain pins                     app/tools/fetch-toolchain.sh, app/prover-native/TOOLCHAIN, circuits/TOOLCHAIN,
                                           and the base image in build/Dockerfile

verification-metadata.xml lists everything Gradle verifies, build plugins and test libraries included. With
--runtime-classpath (the output of `gradle :android:dependencies --configuration releaseRuntimeClasspath`) the
components that end up in the APK get scope "required" and the others "excluded". Without it no scope is set.

The output depends only on the repository, the APK and the commit time (SOURCE_DATE_EPOCH), so two builds of the same
commit give the same file.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

REPO = pathlib.Path(__file__).resolve().parents[1]
GRADLE_NAMESPACE = "{https://schema.gradle.org/dependency-verification}"

# Licences the project has documented for what it ships (NOTICE, app/android/src/main/assets/licenses). Components not
# listed here have no licence field: it is not guessed.
LICENSES = {
    "org.jmrtd:jmrtd": "LGPL-3.0-or-later",
    "net.sf.scuba:scuba-smartcards": "LGPL-3.0-or-later",
    "net.sf.scuba:scuba-sc-android": "LGPL-3.0-or-later",
    "org.ejbca.cvc:cert-cvc": "LGPL-2.1-only",
    "org.bouncycastle:bcprov-jdk18on": "MIT",
    "org.bouncycastle:bcutil-jdk18on": "MIT",
    "org.jetbrains.kotlin:kotlin-stdlib": "Apache-2.0",
    "aztec-packages": "Apache-2.0",
    "msgpack-c": "BSL-1.0",
    "libdeflate": "MIT",
    "nlohmann-json": "MIT",
    "openjpeg": "BSD-2-Clause",
}

# The toolchain pins: (display name, file, variable holding the URL, variable holding the sha256, pattern that finds
# the version in the URL or the name of a variable that holds it).
TOOLCHAIN_PINS = [
    ("Temurin JDK", "app/tools/fetch-toolchain.sh", "JDK_URL", "JDK_SHA256", r"jdk-(\d+\.\d+\.\d+\.\d+)%2B(\d+)"),
    ("Gradle", "app/tools/fetch-toolchain.sh", "GRADLE_URL", "GRADLE_SHA256", r"gradle-([\d.]+)-bin"),
    ("Android SDK platform", "app/tools/fetch-toolchain.sh", "PLATFORM_ZIP", "PLATFORM_SHA256", r"platform-(\d+_r\d+)"),
    ("Android SDK build-tools", "app/tools/fetch-toolchain.sh", "BUILD_TOOLS_ZIP", "BUILD_TOOLS_SHA256", r"build-tools_r(\d+)"),
    ("Android NDK", "app/prover-native/TOOLCHAIN", "NDK_URL", "NDK_SHA256", "NDK_VERSION"),
    ("Rust", "app/prover-native/TOOLCHAIN", "RUST_URL", "RUST_SHA256", "RUST_VERSION"),
    ("Rust standard library for aarch64-linux-android", "app/prover-native/TOOLCHAIN", "RUST_STD_ANDROID_URL",
     "RUST_STD_ANDROID_SHA256", "RUST_VERSION"),
    ("nargo", "circuits/TOOLCHAIN", "NARGO_URL", "NARGO_SHA256", "NARGO_VERSION"),
    ("Barretenberg bb", "circuits/TOOLCHAIN", "BB_URL", "BB_SHA256", "BB_VERSION"),
]
OPTIONAL_TOOLCHAIN_PINS = [
    # Only builds that have the MRZ reader need CMake.
    ("CMake", "app/tools/fetch-toolchain.sh", "CMAKE_ZIP", "CMAKE_SHA256", r"cmake-([\d.]+)-linux"),
]


def read(path):
    return (REPO / path).read_text()


def shell_variables(path):
    """The plain NAME=value lines of a shell file (no quotes, no expansions)."""
    return dict(re.findall(r"^([A-Z][A-Z0-9_]*)=([^\s$\"'#]+)$", read(path), re.MULTILINE))


def property_(name, value):
    return {"name": "ipp:" + name, "value": value}


def sha256_hash(hex_digest):
    return {"alg": "SHA-256", "content": hex_digest}


def license_entry(spdx_id):
    return [{"license": {"id": spdx_id}}]


def with_licence(component, key):
    if key in LICENSES:
        component["licenses"] = license_entry(LICENSES[key])
    return component


# --- Gradle -------------------------------------------------------------------------------------------------------

def runtime_coordinates(classpath_text):
    """(group, name, version) of every dependency in the output of `gradle dependencies`, after conflict resolution."""
    found = set()
    for line in classpath_text.splitlines():
        if not re.match(r"^[| ]*[+\\]--- ", line) or "project :" in line or line.endswith((" (c)", " (n)")):
            continue  # not a dependency of ours, a constraint, or one that did not resolve
        match = re.search(r"--- ([\w.\-]+):([\w.\-]+)(?::([^\s]+))?(?: -> ([^\s]+))?", line)
        if match:
            group, name, version, resolved = match.groups()
            found.add((group, name, resolved or version))
    return found


def gradle_components(runtime):
    """One component per `<component>` of verification-metadata.xml, hashed by its jar or aar (else its pom)."""
    root = ET.fromstring(read("app/gradle/verification-metadata.xml"))
    components = []
    coordinates = set()
    for node in root.iter(GRADLE_NAMESPACE + "component"):
        group, name, version = node.get("group"), node.get("name"), node.get("version")
        coordinates.add((group, name, version))
        artifacts = {a.get("name"): a.find(GRADLE_NAMESPACE + "sha256").get("value") for a in node.iter(GRADLE_NAMESPACE + "artifact")}
        # The jar or aar if there is one; some entries (plugin markers) have only a pom or a Gradle module file.
        main = min(artifacts, key=lambda n: ([".aar", ".jar", ".pom", ".module"].index(n[n.rindex("."):]) if n.endswith((".aar", ".jar", ".pom", ".module")) else 4, n))
        purl = "pkg:maven/%s/%s@%s" % (group, name, version)
        component = {
            "type": "library",
            "bom-ref": purl,
            "group": group,
            "name": name,
            "version": version,
            "purl": purl,
            "hashes": [sha256_hash(artifacts[main])],
            "properties": [property_("artifact", main)],
        }
        if runtime is not None:
            component["scope"] = "required" if (group, name, version) in runtime else "excluded"
        components.append(with_licence(component, "%s:%s" % (group, name)))
    unknown = sorted(runtime - coordinates) if runtime is not None else []
    if unknown:
        sys.exit("sbom: in the runtime classpath but not in verification-metadata.xml: %s" % unknown)
    return components


# --- Cargo --------------------------------------------------------------------------------------------------------

def cargo_components():
    """The crates of app/prover-native/Cargo.lock, except the prover crate itself (it is the app's own code)."""
    components = []
    for block in read("app/prover-native/Cargo.lock").split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "(.*)"$', block, re.MULTILINE))
        if "source" not in fields:
            continue
        name, version, source = fields["name"], fields["version"], fields["source"]
        purl = "pkg:cargo/%s@%s" % (name, version)
        component = {"type": "library", "bom-ref": "%s?source=%s" % (purl, urllib.parse.quote(source, safe="")),
                     "name": name, "version": version, "purl": purl, "scope": "required"}
        if source.startswith("registry+"):
            component["hashes"] = [sha256_hash(fields["checksum"])]
        else:
            url, _, commit = source.removeprefix("git+").partition("#")
            component["externalReferences"] = [{"type": "vcs", "url": url.split("?")[0]}]
            component["properties"] = [property_("git-commit", commit)]
        components.append(component)
    return components


# --- C++ sources, Noir libraries, data ------------------------------------------------------------------------------

def github_component(url, version, commit, scope, properties):
    owner_repo = url.removeprefix("https://github.com/")
    group, name = owner_repo.split("/")
    purl = "pkg:github/%s@%s" % (owner_repo, commit)
    return with_licence({
        "type": "library", "bom-ref": purl, "group": group, "name": name, "version": version, "purl": purl, "scope": scope,
        "externalReferences": [{"type": "vcs", "url": url}],
        "properties": [property_("git-commit", commit)] + properties,
    }, name)


def prover_source_components():
    """The C++ sources pinned in sources.lock. The sha256 there covers the checked-out files, not an archive."""
    components = []
    for line in read("app/prover-native/sources.lock").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, url, commit, tree_sha256, *_ = line.split()
        component = github_component(url, commit[:12], commit, "required", [property_("tree-sha256", tree_sha256)])
        component["name"] = name
        components.append(with_licence(component, name))
    return components


def noir_components():
    """The Noir dependencies of circuits/deps.lock, and the libraries vendored from ZKPassport."""
    components = []
    for line in read("circuits/deps.lock").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        url, tag, commit = line.split()
        components.append(github_component(url, tag, commit, "required", []))
    vendor = read("circuits/vendor/zkpassport/README.md")
    commit = re.search(r"\| Commit \| `([0-9a-f]{40})`", vendor).group(1)
    component = github_component("https://github.com/zkpassport/circuits", commit[:12], commit, "required",
                                 [property_("vendored-in", "circuits/vendor/zkpassport")])
    component["licenses"] = license_entry("Apache-2.0")
    components.append(component)
    return components


def data_component(name, url, sha256, description):
    return {
        "type": "data", "bom-ref": "data:%s:%s" % (name, sha256[:12]), "name": name, "scope": "required",
        "description": description, "hashes": [sha256_hash(sha256)],
        "externalReferences": [{"type": "distribution", "url": url}],
    }


def data_components():
    srs = shell_variables("app/prover-native/srs.sh")
    components = [
        data_component("bn254_g1.dat", srs["G1_URL"], srs["G1_SHA256"],
                       "SRS: the leading G1 points of Aztec's ceremony CRS, in the layout Barretenberg reads (app/prover-native/srs.sh)"),
        data_component("bn254_g2.dat", srs["G2_URL"], srs["G2_SHA256"],
                       "SRS: the G2 point of Aztec's ceremony CRS (app/prover-native/srs.sh)"),
    ]
    tesseract = REPO / "app/tools/fetch-tesseract.sh"
    if tesseract.exists():
        pins = shell_variables("app/tools/fetch-tesseract.sh")
        commit = pins["T4A_COMMIT"]
        source = github_component(pins["T4A_URL"], commit[:12], commit, "required",
                                  [property_("builds", "Tesseract, Leptonica, libjpeg, libpng and the JNI glue, from source")])
        source["name"] = "Tesseract4Android"
        source["licenses"] = license_entry("Apache-2.0")
        components.append(source)
        components.append(data_component("mrz.traineddata", pins["MRZ_URL"], pins["MRZ_SHA256"],
                                         "MRZ language data of Doubango's tesseractMRZ, BSD-3-Clause (app/tools/fetch-tesseract.sh)"))
    openjpeg = REPO / "app/tools/fetch-openjpeg.sh"
    if openjpeg.exists():
        pins = shell_variables("app/tools/fetch-openjpeg.sh")
        component = github_component(pins["OPENJPEG_URL"], "2.5.4", pins["OPENJPEG_COMMIT"], "required",
                                     [property_("tree-sha256", pins["OPENJPEG_SHA256"]),
                                      property_("builds", "libippjp2.so, the JPEG 2000 decoder for the photo of a passport, from source")])
        components.append(with_licence(component, "openjpeg"))
    return components


# --- Toolchain ----------------------------------------------------------------------------------------------------

def toolchain_components():
    """The build tools: not in the APK (scope excluded), but part of what the bytes depend on."""
    pins = TOOLCHAIN_PINS + [pin for pin in OPTIONAL_TOOLCHAIN_PINS if pin[3] in shell_variables(pin[1])]
    components = []
    for name, path, url_variable, sha256_variable, version_source in pins:
        variables = shell_variables(path)
        url = variables[url_variable]
        if not url.startswith("http"):  # the SDK files are named relative to SDK_BASE
            url = variables["SDK_BASE"] + "/" + url
        if version_source in variables:
            version = variables[version_source]
        else:
            version = "+".join(re.search(version_source, url).groups())
        components.append({
            "type": "application", "bom-ref": "toolchain:%s:%s" % (name, version), "name": name, "version": version,
            "scope": "excluded", "hashes": [sha256_hash(variables[sha256_variable])],
            "externalReferences": [{"type": "distribution", "url": url}],
        })
    dockerfile = read("build/Dockerfile")
    image, digest = re.search(r"^FROM (\S+)@sha256:([0-9a-f]{64})", dockerfile, re.MULTILINE).groups()
    snapshot = re.search(r"snapshot\.debian\.org/archive/debian/(\d{8}T\d{6}Z)", dockerfile).group(1)
    components.append({
        "type": "container", "bom-ref": "toolchain:" + image, "name": image, "version": "sha256:" + digest,
        "scope": "excluded", "hashes": [sha256_hash(digest)],
        "description": "Base of the build container (build/Dockerfile); its apt packages come from snapshot.debian.org at " + snapshot,
    })
    return components


# --- The document -------------------------------------------------------------------------------------------------

def build_sbom(apk, version, runtime):
    apk_sha256 = hashlib.sha256(pathlib.Path(apk).read_bytes()).hexdigest()
    if "SOURCE_DATE_EPOCH" not in os.environ:
        sys.exit("sbom: set SOURCE_DATE_EPOCH to the commit time, so that the same commit gives the same SBOM")
    timestamp = datetime.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), datetime.timezone.utc)
    components = (gradle_components(runtime) + cargo_components() + prover_source_components() + noir_components()
                  + data_components() + toolchain_components())
    components.sort(key=lambda c: (c["type"], c["bom-ref"]))
    refs = [c["bom-ref"] for c in components]
    if len(refs) != len(set(refs)):
        sys.exit("sbom: duplicate components: %s" % sorted({r for r in refs if refs.count(r) > 1}))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(uuid.NAMESPACE_URL, "ic-passport-proof sbom of " + apk_sha256),
        "version": 1,
        "metadata": {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "build/sbom.py", "version": "1"}]},
            "component": {
                "type": "application", "bom-ref": "ic-passport-proof", "name": "ic-passport-proof", "version": version,
                "description": "The unsigned release APK. Test releases are not for real use.",
                "hashes": [sha256_hash(apk_sha256)], "licenses": license_entry("Apache-2.0"),
            },
        },
        "components": components,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--apk", required=True, help="the unsigned APK the SBOM describes")
    parser.add_argument("--version", required=True, help="its versionName")
    parser.add_argument("--runtime-classpath", help="output of gradle dependencies --configuration releaseRuntimeClasspath")
    arguments = parser.parse_args()
    runtime = None
    if arguments.runtime_classpath:
        runtime = runtime_coordinates(pathlib.Path(arguments.runtime_classpath).read_text())
    json.dump(build_sbom(arguments.apk, arguments.version, runtime), sys.stdout, indent=1, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
