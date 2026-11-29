// The data group hashes of an LDS Security Object (ICAO 9303-10, section 4.6.2.3):
//
//   LDSSecurityObject ::= SEQUENCE {
//     version              INTEGER,                        -- 0, or 1 with ldsVersionInfo
//     hashAlgorithm        AlgorithmIdentifier,
//     dataGroupHashValues  SEQUENCE OF DataGroupHash,
//     ldsVersionInfo       LDSVersionInfo OPTIONAL }
//   DataGroupHash ::= SEQUENCE { dataGroupNumber INTEGER, dataGroupHashValue OCTET STRING }
//
// Every byte is read at a position computed from the DER lengths before it, so the prover cannot point the
// circuit at another place. With one hash algorithm, all DataGroupHash elements have the same length.
use utils::{read_der_length, types::EContentData};

/// An LDS has data groups 1 to 16.
global MAX_DATA_GROUPS: u32 = 16;

pub struct DataGroupHashes<let HASH_SIZE: u32> {
    pub dg1: [u8; HASH_SIZE],
    pub has_dg15: bool,
    /// Zero when the SOD lists no DG15.
    pub dg15: [u8; HASH_SIZE],
}

/// Reads the DG1 hash, and the DG15 hash if there is one, from `e_content`.
/// `hash_algorithm` is the DER OBJECT IDENTIFIER the data groups must be hashed with.
pub fn read_data_group_hashes<let HASH_SIZE: u32, let OID_SIZE: u32>(
    e_content: EContentData,
    e_content_size: u32,
    hash_algorithm: [u8; OID_SIZE],
) -> DataGroupHashes<HASH_SIZE> {
    assert(e_content[0] == 0x30, "eContent is not a SEQUENCE");
    let (content_len, content_len_octets) = read_der_length(e_content, 1);
    let mut p: u32 = 1 + content_len_octets;
    let end = p + content_len;
    assert(end == e_content_size, "eContent has another length than its DER says");

    assert((e_content[p] == 0x02) & (e_content[p + 1] == 0x01), "Malformed LDS version");
    let version = e_content[p + 2];
    assert(version < 2, "Unknown LDS Security Object version");
    p += 3;

    // AlgorithmIdentifier: the OID, then no parameters or NULL
    assert(e_content[p] == 0x30, "Malformed hash algorithm");
    let algorithm_len = e_content[p + 1] as u32;
    assert(
        (algorithm_len == OID_SIZE) | (algorithm_len == OID_SIZE + 2),
        "Malformed hash algorithm",
    );
    for i in 0..OID_SIZE {
        assert(
            e_content[p + 2 + i] == hash_algorithm[i],
            "The data groups are hashed with another algorithm",
        );
    }
    p += 2 + algorithm_len;

    assert(e_content[p] == 0x30, "Malformed data group hash list");
    let (list_len, list_len_octets) = read_der_length(e_content, p + 1);
    p += 1 + list_len_octets;
    let list_end = p + list_len;
    if version == 0 {
        assert(list_end == end, "Unexpected data after the data group hashes");
    } else {
        assert(list_end < end, "LDS version 1 without version info");
    }

    let entry_len: u32 = HASH_SIZE + 7;
    let mut covered: u32 = 0;
    let mut dg1_count: u32 = 0;
    let mut dg15_count: u32 = 0;
    let mut dg1_at: u32 = 0;
    let mut dg15_at: u32 = 0;
    for i in 0..MAX_DATA_GROUPS {
        let start = p + i * entry_len;
        if start < list_end {
            assert(
                (e_content[start] == 0x30)
                    & (e_content[start + 1] == (HASH_SIZE + 5) as u8)
                    & (e_content[start + 2] == 0x02)
                    & (e_content[start + 3] == 0x01)
                    & (e_content[start + 5] == 0x04)
                    & (e_content[start + 6] == HASH_SIZE as u8),
                "Malformed data group hash",
            );
            let number = e_content[start + 4];
            if number == 1 {
                dg1_count += 1;
                dg1_at = start + 7;
            }
            if number == 15 {
                dg15_count += 1;
                dg15_at = start + 7;
            }
            covered += entry_len;
        }
    }
    // Fails for a seventeenth element and for a last element that is cut short.
    assert(covered == list_len, "The data group hashes do not fill their list");
    assert(dg1_count == 1, "The SOD must list DG1 once");
    assert(dg15_count < 2, "The SOD lists DG15 twice");

    let has_dg15 = dg15_count == 1;
    let mut dg1: [u8; HASH_SIZE] = [0; HASH_SIZE];
    let mut dg15: [u8; HASH_SIZE] = [0; HASH_SIZE];
    for i in 0..HASH_SIZE {
        dg1[i] = e_content[dg1_at + i];
        if has_dg15 {
            dg15[i] = e_content[dg15_at + i];
        }
    }
    DataGroupHashes { dg1, has_dg15, dg15 }
}
