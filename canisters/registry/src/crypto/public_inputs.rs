//! Public inputs of the circuits (crypto-py/ipp_crypto/public_inputs.py): 32-byte big-endian words in a fixed order.
//! This is the `public_inputs` blob of a `Proof`; the order per circuit is fixed in circuits/PUBLIC_INPUTS.md.
use super::poseidon2::{Word, FIELD_MODULUS};

/// One layout per circuit family. A circuit_id is the family name plus the algorithm it handles, e.g.
/// `reg_dsc_rsa4096_sha256`, `reg_dg_sha256`, `request_noaa`, `request_aa_rsa`.
const LAYOUTS: [(&str, &[&str]); 4] = [
    ("reg_dsc", &["csca_root", "comm_1"]),
    ("reg_sod", &["comm_1", "comm_2"]),
    ("reg_dg", &["comm_2", "leaf"]),
    (
        "request",
        &[
            "tree_root",
            "scope_id",
            "binding_hi",
            "binding_lo",
            "current_date",
            "mask",
            "min_age",
            "nullifier",
            "nationality",
            "chip_auth",
        ],
    ),
];

/// The names of a circuit's public inputs, in order.
pub fn layout(circuit_id: &str) -> Result<&'static [&'static str], String> {
    LAYOUTS
        .iter()
        .find(|(family, _)| circuit_id.strip_prefix(family).is_some_and(|rest| rest.starts_with('_')))
        .map(|(_, names)| *names)
        .ok_or_else(|| format!("unknown circuit: {circuit_id}"))
}

/// The words of `circuit_id`, in the order of its layout. Refuses a wrong length and any word that is not a
/// canonical field element, so two different blobs never mean the same values.
pub fn parse(circuit_id: &str, data: &[u8]) -> Result<Vec<Word>, String> {
    let names = layout(circuit_id)?;
    if data.len() != 32 * names.len() {
        return Err(format!("{circuit_id} has {} public inputs", names.len()));
    }
    let words: Vec<Word> = data.chunks_exact(32).map(|w| w.try_into().expect("a chunk of 32 bytes")).collect();
    if words.iter().any(|w| *w >= FIELD_MODULUS) {
        return Err("public input is not a field element".into());
    }
    Ok(words)
}

/// The public inputs of a request circuit by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestInputs {
    pub tree_root: Word,
    pub scope_id: Word,
    pub binding_hi: Word,
    pub binding_lo: Word,
    pub current_date: Word,
    pub mask: Word,
    pub min_age: Word,
    pub nullifier: Word,
    pub nationality: Word,
    pub chip_auth: Word,
}

pub fn parse_request(circuit_id: &str, data: &[u8]) -> Result<RequestInputs, String> {
    let w = parse(circuit_id, data)?;
    let [tree_root, scope_id, binding_hi, binding_lo, current_date, mask, min_age, nullifier, nationality, chip_auth] =
        w[..]
    else {
        return Err(format!("{circuit_id} is not a request circuit"));
    };
    Ok(RequestInputs { tree_root, scope_id, binding_hi, binding_lo, current_date, mask, min_age, nullifier, nationality, chip_auth })
}

/// The two public inputs of a registration circuit (`reg_dsc_*`, `reg_sod_*`, `reg_dg_*`), in order.
pub fn parse_pair(circuit_id: &str, data: &[u8]) -> Result<[Word; 2], String> {
    <[Word; 2]>::try_from(parse(circuit_id, data)?).map_err(|_| format!("{circuit_id} is not a registration circuit"))
}

/// The value of a word that fits in 64 bits (dates, masks, small numbers), or None.
pub fn small(word: &Word) -> Option<u64> {
    word[..24].iter().all(|b| *b == 0).then(|| u64::from_be_bytes(word[24..].try_into().expect("8 bytes")))
}

pub fn word_of_u64(value: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{crypto_py, hex, word_of};

    #[test]
    fn layouts_match_crypto_py() {
        let layouts = crypto_py()["layouts"].as_object().unwrap().clone();
        assert!(layouts.len() >= 14);
        for (circuit_id, names) in layouts {
            let want: Option<Vec<&str>> = names.as_array().map(|a| a.iter().map(|n| n.as_str().unwrap()).collect());
            assert_eq!(layout(&circuit_id).ok().map(|l| l.to_vec()), want, "{circuit_id:?}");
        }
    }

    #[test]
    fn parsing_matches_crypto_py() {
        for c in crypto_py()["public_inputs_parse"].as_array().unwrap() {
            let circuit_id = c["circuit_id"].as_str().unwrap();
            let got = parse(circuit_id, &hex(&c["data"]));
            match c["values"].as_object() {
                None => assert!(got.is_err(), "{circuit_id} {}", c["data"]),
                Some(values) => {
                    let names = layout(circuit_id).unwrap();
                    let want: Vec<Word> = names.iter().map(|n| word_of(&values[*n])).collect();
                    assert_eq!(got.unwrap(), want, "{circuit_id}");
                }
            }
        }
    }

    #[test]
    fn typed_readers_take_only_their_family() {
        let two = [word_of_u64(1), word_of_u64(2)].concat();
        assert_eq!(parse_pair("reg_dg_sha256", &two), Ok([word_of_u64(1), word_of_u64(2)]));
        assert!(parse_request("reg_dg_sha256", &two).is_err());
        let ten: Vec<u8> = (1..=10).flat_map(word_of_u64).collect();
        let r = parse_request("request_noaa", &ten).unwrap();
        assert_eq!((small(&r.tree_root), small(&r.mask), small(&r.chip_auth)), (Some(1), Some(6), Some(10)));
        assert!(parse_pair("request_noaa", &ten).is_err());
    }

    #[test]
    fn small_words() {
        assert_eq!(small(&word_of_u64(u64::MAX)), Some(u64::MAX));
        let mut big = word_of_u64(1);
        big[23] = 1;
        assert_eq!(small(&big), None);
    }
}
