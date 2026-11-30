//! Trust anchors (R16): the countries' CSCA certificates, changed only by a proposal that a controller submits and
//! then applies (PROPOSALS.md). Each applied proposal is one logged change.
use serde_bytes::ByteBuf;

use crate::crypto::csca;
use crate::crypto::merkle::CSCA_TREE_DEPTH;
use crate::crypto::poseidon2::{field, word, FieldElement, Word};
use crate::dates;
use crate::proposals::{self, MAX_ADD};
use crate::rules::{is_authorised, log_entry, Ctx};
use crate::state::{Anchor, CscaLeaf, PendingAnchor, Roots, State, StoredProposal};
use crate::types::*;

/// The current root and the 8 before it are accepted, so registrations proven just before an addition still pass.
const RECENT_CSCA_ROOTS: usize = 9;
const MAX_PAGE_ANCHORS: u32 = 100;
const MAX_PAGE_ENTRIES: u32 = 1000;
const MAX_UNIX_U32: i64 = u32::MAX as i64;

// Instruction budget per trust-anchor call, and the cost model that enforces it. An update may use 40B instructions;
// a call estimated above the budget is refused before it does the work, with a clear error instead of a trap.
// Measured on PocketIC 16.1.0, 29 Nov 2026 (canisters/README.md): proposing 150 real certificates (326 KB, 951
// Poseidon2 permutations) took 0.88B, applying them 0.20B; one permutation is about 0.9M. The constants are rounded
// up: they estimate those two calls at 1.2B and 0.35B.
const INSTRUCTION_BUDGET: u64 = 20_000_000_000;
const COST_PROPOSE_BASE: u64 = 50_000_000;
const COST_PER_PROPOSAL_BYTE: u64 = 500;
const COST_PER_PERMUTATION: u64 = 1_000_000;
const COST_APPLY_BASE: u64 = 50_000_000;
/// Rebuilding the tree and its entries, per leaf after the change.
const COST_PER_CSCA_LEAF: u64 = 2_000_000;

fn within_budget(what: &str, estimate: u64) -> ApiResult<()> {
    if estimate <= INSTRUCTION_BUDGET {
        return Ok(());
    }
    Err(format!(
        "{what} would take about {:.1}B instructions, more than the {:.0}B this registry allows per call; split it \
         into smaller proposals (tools/csca-update does, at {MAX_ADD} certificates)",
        estimate as f64 / 1e9,
        INSTRUCTION_BUDGET as f64 / 1e9
    ))
}

/// Poseidon2 permutations one CSCA leaf costs (rate 3): for the instruction budget.
fn leaf_permutations(public_key: &[u8]) -> u64 {
    (5 + public_key.len().div_ceil(31) as u64 + 2) / 3
}

fn bytes(data: &[u8]) -> ByteBuf {
    ByteBuf::from(data.to_vec())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn key32(data: &[u8]) -> [u8; 32] {
    data.try_into().expect("a stored sha256")
}

/// The accepted trust-anchor root. Without trust anchors it is the root of the empty tree, which no proof can open.
pub fn csca_root(s: &State) -> Word {
    s.csca_roots.get().0.last().copied().unwrap_or_else(|| word(csca::root(&[]).expect("an empty tree")))
}

/// The CSCA tree's leaves in tree order.
pub fn csca_leaves(s: &State) -> Vec<ByteBuf> {
    s.csca_entries.iter().map(|e| e.value().leaf).collect()
}

/// What the phone needs to rebuild the CSCA tree and its own path: every leaf with the fields it hashes.
pub fn csca_entries(s: &State, start: u64, limit: u32) -> Vec<CscaEntry> {
    s.csca_entries
        .range(start..)
        .take(limit.min(MAX_PAGE_ENTRIES) as usize)
        .map(|e| {
            let v = e.value();
            CscaEntry {
                index: *e.key(),
                leaf: v.leaf,
                country: v.country,
                not_after: v.not_after,
                fingerprint: v.fingerprint,
                public_key: v.public_key,
            }
        })
        .collect()
}

/// Trust anchors ordered by certificate sha256, with DER and provenance.
pub fn trust_anchors(s: &State, start: u32, limit: u32) -> Vec<TrustAnchor> {
    s.anchors
        .iter()
        .skip(start as usize)
        .take(limit.min(MAX_PAGE_ANCHORS) as usize)
        .map(|e| {
            let v = e.value();
            TrustAnchor {
                cert_sha256: bytes(e.key()),
                country: v.country,
                issuing_states: v.issuing_states,
                source: v.source,
                not_after: v.not_after,
                added_at_ns: v.added_at_ns,
                proposal_id: v.proposal_id,
                der: v.der,
            }
        })
        .collect()
}

pub fn proposal(s: &State, id: u64) -> Option<ProposalInfo> {
    let p = s.proposals.get(&id)?;
    Some(ProposalInfo {
        id,
        status: if p.applied_at_ns.is_some() { "applied" } else { "pending" }.into(),
        sha256: p.sha256,
        by: p.by,
        at: p.at_ns,
        summary: p.summary,
        applied_at: p.applied_at_ns,
    })
}

/// Validate a proposal and store it pending, with its new leaves computed (so that applying only rebuilds the tree).
pub fn propose_update(s: &mut State, ctx: &Ctx, text: &str) -> ApiResult<u64> {
    if !is_authorised(ctx, "propose_update") {
        return Err("not authorised: only controllers may propose trust-anchor updates".into());
    }
    let parsing = COST_PROPOSE_BASE + COST_PER_PROPOSAL_BYTE * text.len() as u64;
    within_budget("parsing this proposal", parsing)?;
    let p = proposals::parse(text, s.test_mode(), dates::utc_day(ctx.now)).map_err(|e| format!("invalid proposal: {e}"))?;
    let permutations: u64 = p.add.iter().map(|a| leaf_permutations(&a.public_key) * a.issuing_states.len() as u64).sum();
    within_budget("this proposal", parsing + COST_PER_PERMUTATION * permutations)?;
    let add = p
        .add
        .iter()
        .map(|a| {
            let fingerprint = csca::fingerprint(&a.der);
            // A notAfter beyond 2106 (u32) is stored as 2^32 - 1; the circuits do not read it. It is not negative:
            // an expired certificate was refused.
            let not_after = a.not_after_unix.clamp(0, MAX_UNIX_U32) as u32;
            let leaves = a
                .issuing_states
                .iter()
                .map(|code| {
                    let leaf = csca::leaf(*code, &a.public_key, not_after, fingerprint);
                    (String::from_utf8(code.to_vec()).expect("a state code is ASCII"), bytes(&word(leaf)))
                })
                .collect();
            PendingAnchor {
                der: bytes(&a.der),
                sha256: bytes(&a.sha256),
                country: a.country.clone(),
                source: a.source.clone(),
                public_key: bytes(&a.public_key),
                not_after: not_after.into(),
                not_after_day: a.not_after_day,
                fingerprint: bytes(&word(fingerprint)),
                leaves,
            }
        })
        .collect();
    let id = s.config.get().next_proposal_id;
    let summary = format!("proposal {id} ({}): add {}, remove {}", p.created_at, p.add.len(), p.remove.len());
    s.proposals.insert(
        id,
        StoredProposal {
            applied_at_ns: None,
            sha256: bytes(&p.sha256),
            by: ctx.caller,
            at_ns: ctx.now,
            summary: summary.clone(),
            add,
            remove: p.remove.iter().map(|(sha256, _)| bytes(sha256)).collect(),
        },
    );
    s.update_config(|c| c.next_proposal_id = id + 1);
    s.append_log(ctx.now, ctx.caller, "propose", summary, &p.sha256);
    Ok(id)
}

/// Apply a pending proposal: one logged change. All checks run before the first write.
pub fn apply_update(s: &mut State, ctx: &Ctx, id: u64) -> ApiResult<LogEntry> {
    if !is_authorised(ctx, "apply_update") {
        return Err("not authorised: only controllers may apply trust-anchor updates".into());
    }
    let mut p = s.proposals.get(&id).ok_or("unknown proposal")?;
    if p.applied_at_ns.is_some() {
        return Err(format!("proposal {id} is applied"));
    }
    let today = dates::utc_day(ctx.now);
    for a in &p.add {
        if a.not_after_day < today {
            return Err(format!("the proposal adds {}, which has expired since it was proposed", hex(&a.sha256)));
        }
        if s.anchors.contains_key(&key32(&a.sha256)) {
            return Err(format!("the proposal adds {}, which is already a trust anchor", hex(&a.sha256)));
        }
    }
    let mut removed_leaves = 0;
    for sha256 in &p.remove {
        let old = s.anchors.get(&key32(sha256));
        let old = old.ok_or_else(|| format!("the proposal removes {}, which is not a trust anchor", hex(sha256)))?;
        removed_leaves += old.issuing_states.len() as u64;
    }
    let added_leaves: u64 = p.add.iter().map(|a| a.leaves.len() as u64).sum();
    let total = s.csca_entries.len() - removed_leaves + added_leaves;
    if total >= 1 << CSCA_TREE_DEPTH {
        return Err(format!("the CSCA tree would hold {total} leaves; it holds at most 2^{CSCA_TREE_DEPTH} - 1"));
    }
    within_budget("applying this proposal", COST_APPLY_BASE + COST_PER_CSCA_LEAF * total)?;

    for sha256 in &p.remove {
        s.anchors.remove(&key32(sha256));
    }
    for a in &p.add {
        s.anchors.insert(
            key32(&a.sha256),
            Anchor {
                der: a.der.clone(),
                country: a.country.clone(),
                issuing_states: a.leaves.iter().map(|(code, _)| code.clone()).collect(),
                source: a.source.clone(),
                not_after: a.not_after,
                added_at_ns: ctx.now,
                proposal_id: id,
            },
        );
    }
    // The tree's order is the order certificates were added (the `add` order of each proposal, one leaf per
    // issuing-state code); a removal deletes a certificate's leaves and the later ones move up.
    let mut entries: Vec<CscaLeaf> = s.csca_entries.iter().map(|e| e.value()).collect();
    let first_changed = if p.remove.is_empty() { entries.len() } else { 0 };
    entries.retain(|e| !p.remove.contains(&e.cert_sha256));
    for a in &p.add {
        entries.extend(a.leaves.iter().map(|(code, leaf)| CscaLeaf {
            leaf: leaf.clone(),
            country: code.clone(),
            not_after: a.not_after,
            fingerprint: a.fingerprint.clone(),
            public_key: a.public_key.clone(),
            cert_sha256: a.sha256.clone(),
        }));
    }
    let leaves: Vec<FieldElement> = entries.iter().map(|e| field(&key32(&e.leaf)).expect("a stored leaf")).collect();
    let root = word(csca::root(&leaves).expect("the leaves were counted against the tree's size"));
    for index in entries.len() as u64..s.csca_entries.len() {
        s.csca_entries.remove(&index);
    }
    for (index, entry) in entries.into_iter().enumerate().skip(first_changed) {
        s.csca_entries.insert(index as u64, entry);
    }
    // A removal may be a revocation, so older roots (which contain the removed key) stop being accepted.
    let mut roots = if p.remove.is_empty() { s.csca_roots.get().0.clone() } else { vec![] };
    roots.push(root);
    let excess = roots.len().saturating_sub(RECENT_CSCA_ROOTS);
    roots.drain(..excess);
    s.csca_roots.set(Roots(roots));

    let summary = format!(
        "proposal {id} applied: added {}, removed {}; {} trust anchors, {} leaves; csca_root {}",
        p.add.len(),
        p.remove.len(),
        s.anchors.len(),
        leaves.len(),
        &hex(&root)[..16]
    );
    p.applied_at_ns = Some(ctx.now);
    p.add.clear();
    p.remove.clear();
    let sha256 = p.sha256.clone();
    s.proposals.insert(id, p);
    let seq = s.append_log(ctx.now, ctx.caller, "csca_update", summary, &sha256);
    Ok(log_entry(s, seq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::registry_python;

    #[test]
    fn the_estimate_counts_permutations_as_the_python_registry_did() {
        for case in registry_python()["leaf_permutations"].as_array().unwrap() {
            assert_eq!(leaf_permutations(&vec![0; case[0].as_u64().unwrap() as usize]), case[1].as_u64().unwrap());
        }
    }

    #[test]
    fn a_call_estimated_above_the_budget_is_refused_with_the_numbers() {
        assert!(within_budget("x", INSTRUCTION_BUDGET).is_ok());
        let e = within_budget("this proposal", 21_500_000_000).unwrap_err();
        assert!(e.starts_with("this proposal would take about 21.5B instructions, more than the 20B"), "{e}");
    }
}
