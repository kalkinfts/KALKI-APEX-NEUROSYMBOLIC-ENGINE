//! Semi-naive Datalog closure with deterministic BLAKE3 derivation provenance.
use std::collections::{BTreeMap, BTreeSet};

type Bindings = BTreeMap<String, String>;
type ProofParents = Vec<[u8; 32]>;
type JoinOutput = Vec<(Bindings, ProofParents)>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Atom { pub predicate: String, pub subject: String, pub object: String }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenancedFact {
    pub atom: Atom,
    pub proof_hash: [u8; 32],
    pub parent_proofs: Vec<[u8; 32]>,
    pub rule_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule { pub id: String, pub head: Atom, pub body: Vec<Atom> }

#[derive(Default)]
pub struct DatalogEngine {
    facts: BTreeMap<Atom, BTreeSet<[u8; 32]>>,
    proofs: BTreeMap<[u8; 32], ProvenancedFact>,
}

impl DatalogEngine {
    /// The source bytes should be the authenticated canonical envelope or its
    /// verified digest. Provenance records origin; it does not authenticate it.
    pub fn assert_fact(&mut self, atom: Atom, source_bytes: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-01101983-FACT-SOURCE-V1\0");
        h.update(&(source_bytes.len() as u64).to_be_bytes());
        h.update(source_bytes);
        let proof_hash = *h.finalize().as_bytes();
        self.facts.entry(atom.clone()).or_default().insert(proof_hash);
        self.proofs.entry(proof_hash).or_insert(ProvenancedFact {
            atom, proof_hash, parent_proofs: Vec::new(), rule_id: None,
        });
        proof_hash
    }

    /// Semi-naive least-fixed-point evaluation. In each round one body position
    /// is restricted to the previous delta; all other positions use known facts.
    pub fn evaluate(&mut self, rules: &[Rule], max_rounds: usize) -> usize {
        let mut delta: BTreeSet<Atom> = self.facts.keys().cloned().collect();
        let mut rounds = 0;
        while !delta.is_empty() && rounds < max_rounds {
            rounds += 1;
            let snapshot = self.facts.clone();
            let mut next_delta = BTreeSet::new();
            for rule in rules {
                if rule.body.is_empty() || rule.body.len() > 8 { continue; }
                for delta_position in 0..rule.body.len() {
                    let mut output = JoinOutput::new();
                    let context = JoinContext { rule, delta_position, facts: &snapshot, delta: &delta };
                    join_body(&context, 0, &mut BTreeMap::new(), &mut Vec::new(), &mut output);
                    for (bindings, mut parents) in output {
                        let Some(atom) = instantiate(&rule.head, &bindings) else { continue };
                        parents.sort();
                        parents.dedup();
                        if parents.is_empty() { continue; }
                        let proof_hash = derivation_hash(&rule.id, &atom, &parents);
                        if self.facts.entry(atom.clone()).or_default().insert(proof_hash) {
                            self.proofs.insert(proof_hash, ProvenancedFact {
                                atom: atom.clone(), proof_hash, parent_proofs: parents,
                                rule_id: Some(rule.id.clone()),
                            });
                            next_delta.insert(atom);
                        }
                    }
                }
            }
            delta = next_delta;
        }
        rounds
    }

}

struct JoinContext<'a> {
    rule: &'a Rule,
    delta_position: usize,
    facts: &'a BTreeMap<Atom, BTreeSet<[u8; 32]>>,
    delta: &'a BTreeSet<Atom>,
}

fn join_body(
    context: &JoinContext<'_>,
    position: usize,
    bindings: &mut Bindings,
    parents: &mut ProofParents,
    output: &mut JoinOutput,
) {
    if position == context.rule.body.len() {
        output.push((bindings.clone(), parents.clone()));
        return;
    }
    let pattern = &context.rule.body[position];
    for (candidate, proofs) in context.facts {
        if position == context.delta_position && !context.delta.contains(candidate) { continue; }
        let mut next = bindings.clone();
        if !matches_atom(pattern, candidate, &mut next) { continue; }
        for proof in proofs {
            parents.push(*proof);
            join_body(context, position + 1, &mut next, parents, output);
            parents.pop();
        }
    }
}

impl DatalogEngine {
    pub fn facts(&self) -> Vec<Atom> { self.facts.keys().cloned().collect() }

    pub fn proofs_for(&self, atom: &Atom) -> Vec<ProvenancedFact> {
        self.facts.get(atom).into_iter().flatten()
            .filter_map(|hash| self.proofs.get(hash).cloned()).collect()
    }

    pub fn verify_proof(&self, hash: &[u8; 32]) -> bool {
        let Some(proof) = self.proofs.get(hash) else { return false };
        match &proof.rule_id {
            Some(rule) => derivation_hash(rule, &proof.atom, &proof.parent_proofs) == *hash
                && proof.parent_proofs.iter().all(|parent| self.proofs.contains_key(parent)),
            None => proof.parent_proofs.is_empty(),
        }
    }
}

fn variable(term: &str) -> bool { term.starts_with('$') && term.len() > 1 }

fn bind(pattern: &str, value: &str, bindings: &mut BTreeMap<String, String>) -> bool {
    if !variable(pattern) { return pattern == value; }
    match bindings.get(pattern) {
        Some(existing) => existing == value,
        None => { bindings.insert(pattern.to_owned(), value.to_owned()); true }
    }
}

fn matches_atom(pattern: &Atom, value: &Atom, bindings: &mut BTreeMap<String, String>) -> bool {
    pattern.predicate == value.predicate
        && bind(&pattern.subject, &value.subject, bindings)
        && bind(&pattern.object, &value.object, bindings)
}

fn instantiate(atom: &Atom, bindings: &BTreeMap<String, String>) -> Option<Atom> {
    let term = |s: &str| if variable(s) { bindings.get(s).cloned() } else { Some(s.to_owned()) };
    Some(Atom { predicate: atom.predicate.clone(), subject: term(&atom.subject)?,
        object: term(&atom.object)? })
}

fn derivation_hash(rule: &str, atom: &Atom, parents: &[[u8; 32]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI-01101983-DATALOG-DERIVATION-V1\0");
    h.update(&(rule.len() as u64).to_be_bytes()); h.update(rule.as_bytes());
    for part in [&atom.predicate, &atom.subject, &atom.object] {
        h.update(&(part.len() as u64).to_be_bytes()); h.update(part.as_bytes());
    }
    h.update(&(parents.len() as u64).to_be_bytes());
    for parent in parents { h.update(parent); }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn atom(p: &str, s: &str, o: &str) -> Atom {
        Atom { predicate:p.into(), subject:s.into(), object:o.into() }
    }
    #[test]
    fn multiple_rules_reach_fixpoint_with_provenance() {
        let mut engine = DatalogEngine::default();
        engine.assert_fact(atom("trusts","A","B"), b"source-a");
        engine.assert_fact(atom("trusts","B","C"), b"source-b");
        engine.assert_fact(atom("located_in","C","MU"), b"source-c");
        let rules = vec![
            Rule { id:"transitive".into(), head:atom("trusts","$x","$z"),
                body:vec![atom("trusts","$x","$y"),atom("trusts","$y","$z")] },
            Rule { id:"trusted-place".into(), head:atom("can_reach","$x","$place"),
                body:vec![atom("trusts","$x","$y"),atom("located_in","$y","$place")] },
        ];
        engine.evaluate(&rules, 32);
        let transitive = engine.proofs_for(&atom("trusts","A","C"));
        assert!(!transitive.is_empty());
        assert!(transitive.iter().all(|p| engine.verify_proof(&p.proof_hash)));
        assert!(engine.facts().contains(&atom("can_reach","B","MU")));
    }
}
