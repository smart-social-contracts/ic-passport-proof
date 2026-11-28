#!/usr/bin/env bash
# Download the inputs of the coverage analysis into $1 (default: ./dl). Downloaded files are untrusted data: never execute them.
# Plain curl, no accounts, no terms clicked. The ICAO master list and PKD are NOT fetched (they sit behind a terms agreement).
set -euo pipefail
D="${1:-dl}"; mkdir -p "$D"/{de,nl,it,se,self,zkp,misc}
c() { curl -fsSL --retry 2 -m 120 "$@"; }
# Germany (BSI): master list zip + the current self-signed CSCA (SHA-256 published on the BSI page)
c -o "$D/de/GermanMasterList.zip" "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/GermanMasterList.zip?__blob=publicationFile"
unzip -oq "$D/de/GermanMasterList.zip" -d "$D/de/x"
c -o "$D/de/csca-germany_10-2024_self_signed.zip" "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/csca-germany_10-2024_self_signed.zip?__blob=publicationFile&v=2"
unzip -oq "$D/de/csca-germany_10-2024_self_signed.zip" -d "$D/de/csca-germany_10-2024_self_signed"
# Netherlands (NPKD, CC BY 4.0)
c -o "$D/nl/NL_MASTERLIST.mls" "https://www.npkd.nl/files/ml/NL_MASTERLIST.mls"
c -o "$D/nl/nl_selfsigned.cer" "https://www.npkd.nl/files/certificates/nl-csca-certificates/(240621000000Z-370630000000Z)%20Serialnumber=7,CN=CSCA%20NL,OU=Kingdom%20of%20the%20Netherlands,O=Kingdom%20of%20the%20Netherlands,C=NL.cer"
# Italy (Ministry of Interior)
c -o "$D/it/IT_MasterListCSCA.zip" "https://csca-ita.interno.gov.it/certificatiCSCA/IT_MasterListCSCA.zip"
unzip -oq "$D/it/IT_MasterListCSCA.zip" -d "$D/it/x"
c -o "$D/it/CSCA05.cer" "https://csca-ita.interno.gov.it/certificatiCSCA/CSCA05.cer"
# Sweden (Police Authority)
c -o "$D/se/SWE.ml" "http://cert.polisen.se/CSCA/SWE.ml"
c -o "$D/se/SE_CSCA_0737FED492F1EDB7.der" "http://cert.polisen.se/CSCA/SE_CSCA_0737FED492F1EDB7.der"
# Third-party datasets (pinned)
c "https://raw.githubusercontent.com/selfxyz/self/8caba40bb6638f1a57d92d877695292be246a231/common/pubkeys/public_keys_parsed.json" | gzip -9 > "$D/self/public_keys_parsed.json.gz"
c "https://certificates.zkpassport.id/mainnet/0x103662fb872f5dba268c67fdc7600243b4741215d7442657539b4c39e461876c.json" | gunzip > "$D/zkp/certs.unz.json"
c -o "$D/misc/wb_pop.json" "https://api.worldbank.org/v2/country/all/indicator/SP.POP.TOTL?date=2023&format=json&per_page=400"
# Source repos (commits are recorded in docs/phase0/coverage.md); the matrix script reads two files from zkpassport-packages
mkdir -p "$D/../repos"
[ -d "$D/../repos/zkpassport-packages" ] || { git clone -q --depth 1 https://github.com/zkpassport/zkpassport-packages.git "$D/../repos/zkpassport-packages"; git -C "$D/../repos/zkpassport-packages" fetch -q --depth 1 origin ed171bd8ec5a00a0f7d2e5fa5e9d8ac1dae63827 && git -C "$D/../repos/zkpassport-packages" checkout -q ed171bd8ec5a00a0f7d2e5fa5e9d8ac1dae63827; }
sha256sum "$D"/de/GermanMasterList.zip "$D"/nl/NL_MASTERLIST.mls "$D"/it/IT_MasterListCSCA.zip "$D"/se/SWE.ml
