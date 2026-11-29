## This is a DRAFT. It is a test build, not a release.

- **Draft.** It has not been published, and the tag it names does not exist yet: GitHub creates the tag when the
  maintainer publishes the release, at the commit this draft points to.
- **Test-signed.** `*-TEST-SIGNED.apk` is signed with a throwaway key that CI made for this run and then threw away; its
  certificate says "TEST KEY - NOT THE RELEASE KEY". The release key is on the maintainer's hardware key and has not been
  used. The test-signed file is here to show that the build and the signature can be separated, not to be installed.
- **Never run on a phone.** No build of this app has been installed on a phone or read a chip. NFC, PACE, BAC and the
  prover on a real device are untested.
- **Synthetic data only.** Every test used synthetic passports and a test registry. Nothing was checked with a real document.
- **Not for real use.** Do not trust a result of this build as a verification of anyone's passport.

`*-unsigned.apk` is what the build container makes. Anyone can rebuild it from the commit with `build/rebuild.sh` and
check it against a signed APK with `apksigcopier compare` (docs/REBUILDING.md). `*.cdx.json` is the SBOM (CycloneDX) and
`*-lgpl-sources.tar.gz` the source of the LGPL libraries inside the APK (JMRTD, SCUBA, cert-cvc).
