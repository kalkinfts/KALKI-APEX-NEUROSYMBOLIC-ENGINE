//! Text rule compiler and stratified semi-naive Datalog evaluator.
//! Syntax: head(X,Y) :- positive(X,Y), not blocked(Y).
//! Variables begin uppercase; constants are identifiers or quoted strings.
//! Function symbols, arithmetic, disjunction and aggregates are intentionally rejected.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type RuleBindings = BTreeMap<String, FactValue>;
type RuleParents = Vec<[u8; 32]>;
type JoinMatches = Vec<(RuleBindings, RuleParents)>;

const MAX_FACT_PREDICATE_BYTES: usize = 256;
const MAX_FACT_TERMS: usize = 128;
const MAX_FACT_VALUE_BYTES: usize = 65_536;
const MAX_FACT_CANONICAL_BYTES: usize = 256 * 1024;
const MAX_PEER_PROOFS: usize = 4_096;
const MAX_PROOF_PARENTS: usize = 128;
const MAX_PROOF_DEPTH: usize = 1_024;
const MAX_STORED_PROOFS: usize = 1_000_000;
const MAX_JOIN_MATCHES_PER_EVALUATION: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Term { Var(String), Const(String) }

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Atom { pub predicate: String, pub terms: Vec<Term> }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Literal { pub atom: Atom, pub negated: bool }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule { pub id: String, pub head: Atom, pub body: Vec<Literal>, pub stratum: usize }

/// Typed Datalog value. Variant tags are part of the canonical BLAKE3 encoding,
/// so integer 1, UTF-8 string "1", and byte 0x31 are distinct facts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FactValue {
    Int(i64),
    Bytes(Vec<u8>),
    Str(String),
}

impl From<String> for FactValue {
    fn from(value: String) -> Self { Self::Str(value) }
}
impl From<&str> for FactValue {
    fn from(value: &str) -> Self { Self::Str(value.to_owned()) }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fact { pub predicate: String, pub terms: Vec<FactValue> }

/// Signed extensional-database input. The signature covers namespace, epoch,
/// author key and canonical fact encoding; it does not sign an inferred conclusion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBaseFact {
    pub fact: Fact,
    pub epoch: u64,
    pub author_pubkey: [u8; 32],
    /// Vec is length-checked to exactly 64 bytes before Ed25519 verification.
    pub signature: Vec<u8>,
}

impl SignedBaseFact {
    pub fn sign(fact: Fact, epoch: u64, key: &SigningKey) -> Self {
        let author_pubkey = key.verifying_key().to_bytes();
        let message = base_signing_bytes(&fact, epoch, &author_pubkey);
        Self { fact, epoch, author_pubkey, signature: key.sign(&message).to_bytes().to_vec() }
    }
    pub fn verify(&self, trusted_authorities: &BTreeMap<[u8; 32], u64>) -> bool {
        let Some(minimum_epoch) = trusted_authorities.get(&self.author_pubkey) else { return false; };
        if !fact_within_bounds(&self.fact) || self.epoch < *minimum_epoch || self.signature.len() != 64 { return false; }
        let Ok(key) = VerifyingKey::from_bytes(&self.author_pubkey) else { return false };
        let Ok(bytes) = <[u8; 64]>::try_from(self.signature.as_slice()) else { return false };
        key.verify(&base_signing_bytes(&self.fact, self.epoch, &self.author_pubkey), &Signature::from_bytes(&bytes)).is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub fact: Fact,
    pub rule_id: Option<String>,
    /// Ordered according to the rule's body, not sorted: order and multiplicity matter.
    pub parents: Vec<[u8; 32]>,
    pub negation_barrier: Option<[u8; 32]>,
    /// Present only for signed EDB roots; derived records carry parent proofs.
    pub base_record: Option<SignedBaseFact>,
    pub hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceMerkleProof {
    pub leaf_index: u64,
    pub leaf_count: u64,
    pub siblings: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    Syntax(String), UnsafeNegation(String), UnstratifiedNegation, InvalidRule(String), InvalidProof(String),
}
impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for CompileError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token { Ident(String), Quoted(String), LParen, RParen, Comma, Dot, ColonDash, Not }

fn lex(input: &str) -> Result<Vec<Token>, CompileError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0; let mut out = Vec::new();
    while i < chars.len() {
        if chars[i].is_whitespace() { i += 1; continue; }
        match chars[i] {
            '(' => { out.push(Token::LParen); i += 1; }
            ')' => { out.push(Token::RParen); i += 1; }
            ',' => { out.push(Token::Comma); i += 1; }
            '.' => { out.push(Token::Dot); i += 1; }
            ':' if i + 1 < chars.len() && chars[i+1] == '-' => { out.push(Token::ColonDash); i += 2; }
            '"' | '\'' => {
                let quote = chars[i]; i += 1; let mut s = String::new();
                while i < chars.len() && chars[i] != quote {
                    if chars[i] == '\\' {
                        i += 1;
                        if i >= chars.len() { return Err(CompileError::Syntax("unterminated escape".into())); }
                        s.push(match chars[i] { 'n' => '\n', 'r' => '\r', 't' => '\t', c => c });
                    } else { s.push(chars[i]); }
                    i += 1;
                }
                if i >= chars.len() { return Err(CompileError::Syntax("unterminated quoted constant".into())); }
                i += 1; out.push(Token::Quoted(s));
            }
            c if c.is_alphanumeric() || c == '_' => {
                let start = i; i += 1;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') { i += 1; }
                let word: String = chars[start..i].iter().collect();
                out.push(if word == "not" { Token::Not } else { Token::Ident(word) });
            }
            c => return Err(CompileError::Syntax(format!("unexpected character {c:?}"))),
        }
    }
    Ok(out)
}

struct Parser { tokens: Vec<Token>, pos: usize }
impl Parser {
    fn peek(&self) -> Option<&Token> { self.tokens.get(self.pos) }
    fn take(&mut self) -> Option<Token> { let t = self.tokens.get(self.pos).cloned(); self.pos += usize::from(t.is_some()); t }
    fn expect(&mut self, expected: Token) -> Result<(), CompileError> {
        if self.take() == Some(expected.clone()) { Ok(()) }
        else { Err(CompileError::Syntax(format!("expected {expected:?}"))) }
    }
    fn atom(&mut self) -> Result<Atom, CompileError> {
        let predicate = match self.take() { Some(Token::Ident(s)) => s, _ => return Err(CompileError::Syntax("expected predicate".into())) };
        self.expect(Token::LParen)?;
        let mut terms = Vec::new();
        if self.peek() != Some(&Token::RParen) {
            loop {
                terms.push(match self.take() {
                    Some(Token::Ident(s)) if s.chars().next().is_some_and(char::is_uppercase) || s.starts_with('_') =>
                        Term::Var(s),
                    Some(Token::Ident(s)) => Term::Const(s),
                    Some(Token::Quoted(s)) => Term::Const(s),
                    _ => return Err(CompileError::Syntax("expected variable or constant".into())),
                });
                if self.peek() == Some(&Token::Comma) { self.take(); } else { break; }
            }
        }
        self.expect(Token::RParen)?;
        Ok(Atom { predicate, terms })
    }
    fn rule(&mut self, index: usize) -> Result<Rule, CompileError> {
        let head = self.atom()?;
        self.expect(Token::ColonDash)?;
        let mut body = Vec::new();
        loop {
            let negated = if self.peek() == Some(&Token::Not) { self.take(); true } else { false };
            body.push(Literal { atom: self.atom()?, negated });
            if self.peek() == Some(&Token::Comma) { self.take(); } else { break; }
        }
        self.expect(Token::Dot)?;
        if self.peek().is_some() { return Err(CompileError::Syntax("trailing tokens".into())); }
        let mut positive_vars = BTreeSet::new();
        for lit in body.iter().filter(|l| !l.negated) {
            for t in &lit.atom.terms { if let Term::Var(v) = t { positive_vars.insert(v.clone()); } }
        }
        for lit in body.iter().filter(|l| l.negated) {
            for t in &lit.atom.terms {
                if let Term::Var(v) = t {
                    if !positive_vars.contains(v) { return Err(CompileError::UnsafeNegation(v.clone())); }
                }
            }
        }
        // Positive literals are evaluated before negation, making bindings explicit.
        body.sort_by_key(|l| l.negated);
        Ok(Rule { id: format!("rule-{index}"), head, body, stratum: 0 })
    }
}

pub fn compile_rules(source: &str) -> Result<Vec<Rule>, CompileError> {
    let statements = split_statements(source)?;
    let mut rules = Vec::new();
    for (i, statement) in statements.iter().enumerate() {
        let mut parser = Parser { tokens: lex(statement)?, pos: 0 };
        rules.push(parser.rule(i)?);
    }
    assign_strata(&mut rules)?;
    Ok(rules)
}

fn split_statements(source: &str) -> Result<Vec<String>, CompileError> {
    let mut out = Vec::new(); let mut start = 0; let mut quoted = None; let mut escaped = false;
    for (i, c) in source.char_indices() {
        if let Some(q) = quoted {
            if escaped { escaped = false; }
            else if c == '\\' { escaped = true; }
            else if c == q { quoted = None; }
        } else if c == '"' || c == '\'' { quoted = Some(c); }
        else if c == '.' { out.push(source[start..=i].trim().to_owned()); start = i + 1; }
    }
    if quoted.is_some() { return Err(CompileError::Syntax("unterminated quote".into())); }
    if !source[start..].trim().is_empty() { return Err(CompileError::Syntax("rule must end with '.'".into())); }
    if out.is_empty() { return Err(CompileError::Syntax("no rules supplied".into())); }
    Ok(out)
}

fn assign_strata(rules: &mut [Rule]) -> Result<(), CompileError> {
    let mut strata: BTreeMap<String, usize> = BTreeMap::new();
    for r in rules.iter() { strata.entry(r.head.predicate.clone()).or_insert(0); }
    let limit = strata.len().saturating_add(1);
    for iteration in 0..=limit {
        let mut changed = false;
        for r in rules.iter() {
            let required = r.body.iter().map(|l| {
                strata.get(&l.atom.predicate).copied().unwrap_or(0) + usize::from(l.negated)
            }).max().unwrap_or(0);
            let current = strata.entry(r.head.predicate.clone()).or_insert(0);
            if *current < required { *current = required; changed = true; }
        }
        if !changed { break; }
        if iteration == limit { return Err(CompileError::UnstratifiedNegation); }
    }
    for r in rules { r.stratum = strata.get(&r.head.predicate).copied().unwrap_or(0); }
    Ok(())
}

#[derive(Clone, Default)]
pub struct PcasEngine {
    facts: BTreeMap<Fact, BTreeSet<[u8; 32]>>,
    proofs: BTreeMap<[u8; 32], Proof>,
    trusted_authorities: BTreeMap<[u8; 32], u64>,
    pending_delta: BTreeSet<Fact>,
    rule_set_digest: Option<[u8; 32]>,
}
impl PcasEngine {
    /// Register a source key at epoch 1 unless a stricter minimum is already configured.
    pub fn register_source_authority(&mut self, public_key: [u8; 32]) {
        self.trusted_authorities.entry(public_key).or_insert(1);
    }

    /// Set a monotonically increasing minimum source epoch. Advancing the
    /// minimum removes stale EDB roots and all derived proofs; callers then
    /// re-run the local rules over the remaining trusted roots.
    pub fn register_source_authority_at_epoch(
        &mut self,
        public_key: [u8; 32],
        minimum_epoch: u64,
    ) -> Result<usize, CompileError> {
        if minimum_epoch == 0 {
            return Err(CompileError::InvalidProof("source authority epoch must be non-zero".into()));
        }
        if let Some(existing) = self.trusted_authorities.get(&public_key) {
            if minimum_epoch < *existing {
                return Err(CompileError::InvalidProof("source authority minimum epoch cannot move backwards".into()));
            }
        }
        self.trusted_authorities.insert(public_key, minimum_epoch);
        Ok(self.rebuild_after_authority_change())
    }

    /// Revoke a source key and invalidate all EDB/IDB records derived from it.
    pub fn revoke_source_authority(&mut self, public_key: [u8; 32]) -> usize {
        self.trusted_authorities.remove(&public_key);
        self.rebuild_after_authority_change()
    }

    fn rebuild_after_authority_change(&mut self) -> usize {
        let before = self.proofs.len();
        let authorities = &self.trusted_authorities;
        self.proofs.retain(|_, proof| {
            proof.base_record.as_ref().is_some_and(|record| record.verify(authorities))
        });
        self.facts.clear();
        for (hash, proof) in &self.proofs {
            self.facts.entry(proof.fact.clone()).or_default().insert(*hash);
        }
        self.pending_delta = self.facts.keys().cloned().collect();
        self.rule_set_digest = None;
        before - self.proofs.len()
    }

    /// Verify authority allowlisting, minimum epoch and Ed25519 signature before mutating state.
    pub fn insert_signed_base(&mut self, record: SignedBaseFact) -> Result<[u8; 32], CompileError> {
        if !record.verify(&self.trusted_authorities) {
            return Err(CompileError::InvalidProof("base fact signature or source authority rejected".into()));
        }
        let hash = source_hash(&record);
        if !self.proofs.contains_key(&hash) && self.proofs.len() >= MAX_STORED_PROOFS {
            return Err(CompileError::InvalidProof("stored proof capacity exhausted".into()));
        }
        let fact = record.fact.clone();
        let proof = Proof { fact: fact.clone(), rule_id: None, parents: vec![], negation_barrier: None, base_record: Some(record), hash };
        if let Some(existing) = self.proofs.get(&hash) {
            if existing != &proof { return Err(CompileError::InvalidProof("base record hash collision".into())); }
        } else {
            self.facts.entry(fact.clone()).or_default().insert(hash);
            self.proofs.insert(hash, proof);
            self.pending_delta.insert(fact);
        }
        Ok(hash)
    }

    pub fn export_proofs(&self) -> Vec<Proof> {
        self.proofs.values().filter(|proof| proof.rule_id.is_none() || proof.negation_barrier.is_none())
            .cloned().collect()
    }

    /// Atomically import a peer proof DAG. Every EDB root must be signed by a
    /// locally trusted authority and every IDB record must re-derive under the
    /// receiver's exact compiled rules before any state is changed.
    /// Validate a peer proof batch without changing local state. The returned
    /// list contains only new, fully verified proof records in deterministic order.
    pub fn validate_peer_proofs(&self, incoming: Vec<Proof>, rules: &[Rule]) -> Result<Vec<Proof>, CompileError> {
        if incoming.len() > MAX_PEER_PROOFS
            || incoming.iter().any(|proof| !fact_within_bounds(&proof.fact) || proof.parents.len() > MAX_PROOF_PARENTS) {
            return Err(CompileError::InvalidProof("peer proof batch exceeds structural bounds".into()));
        }
        let mut combined = self.proofs.clone();
        for proof in incoming {
            if let Some(existing) = combined.get(&proof.hash) {
                if existing != &proof { return Err(CompileError::InvalidProof("proof hash collision with differing content".into())); }
            } else { combined.insert(proof.hash, proof); }
        }
        if combined.len() > MAX_STORED_PROOFS {
            return Err(CompileError::InvalidProof("stored proof capacity exceeded".into()));
        }
        let candidates: Vec<[u8; 32]> = combined.keys().copied()
            .filter(|hash| !self.proofs.contains_key(hash)).collect();
        let mut visiting = BTreeSet::new();
        let mut verified = BTreeSet::new();
        for hash in &candidates {
            if !verify_semantic_proof(*hash, &combined, rules, &self.trusted_authorities, &mut visiting, &mut verified) {
                return Err(CompileError::InvalidProof("incoming proof DAG failed independent verification".into()));
            }
        }
        Ok(candidates.into_iter().map(|hash| combined.get(&hash).expect("verified candidate exists").clone()).collect())
    }

    /// Atomically import a peer proof DAG after read-only independent verification.
    pub fn import_peer_proofs(&mut self, incoming: Vec<Proof>, rules: &[Rule]) -> Result<usize, CompileError> {
        let accepted = self.validate_peer_proofs(incoming, rules)?;
        let imported = accepted.len();
        for proof in accepted {
            let hash = proof.hash;
            self.facts.entry(proof.fact.clone()).or_default().insert(hash);
            self.pending_delta.insert(proof.fact.clone());
            self.proofs.insert(hash, proof);
        }
        Ok(imported)
    }

    /// Evaluate on a private working copy and publish the new state only when
    /// the complete bounded fixpoint succeeds. Budget exhaustion or invalid
    /// rules therefore cannot expose a partially applied derived state.
    pub fn evaluate(&mut self, rules: &[Rule], max_rounds_per_stratum: usize) -> Result<usize, CompileError> {
        let mut candidate = self.clone();
        let derived = candidate.evaluate_inner(rules, max_rounds_per_stratum)?;
        *self = candidate;
        Ok(derived)
    }

    fn evaluate_inner(&mut self, rules: &[Rule], max_rounds_per_stratum: usize) -> Result<usize, CompileError> {
        let current_rule_digest = rules_digest(rules);
        let mut carry_delta = std::mem::take(&mut self.pending_delta);

        // Rule-set changes invalidate prior IDB conclusions. Retain only
        // authenticated EDB roots and deterministically rebuild derived state.
        if self.rule_set_digest.is_some_and(|previous| previous != current_rule_digest) {
            self.proofs.retain(|_, proof| proof.rule_id.is_none());
            self.facts.clear();
            for (hash, proof) in &self.proofs {
                self.facts.entry(proof.fact.clone()).or_default().insert(*hash);
            }
            carry_delta = self.facts.keys().cloned().collect();
        } else if !carry_delta.is_empty() && rules.iter().any(|rule| rule.body.iter().any(|literal| literal.negated)) {
            // Stratified negation is non-monotonic: new lower-stratum facts may
            // invalidate prior conclusions. Rebuild IDB from authenticated EDB.
            self.proofs.retain(|_, proof| proof.rule_id.is_none());
            self.facts.clear();
            for (hash, proof) in &self.proofs {
                self.facts.entry(proof.fact.clone()).or_default().insert(*hash);
            }
            carry_delta = self.facts.keys().cloned().collect();
        }
        self.rule_set_digest = Some(current_rule_digest);
        if carry_delta.is_empty() { return Ok(0); }

        let max_stratum = rules.iter().map(|rule| rule.stratum).max().unwrap_or(0);
        let mut derived = 0;
        let mut remaining_matches = MAX_JOIN_MATCHES_PER_EVALUATION;
        for stratum in 0..=max_stratum {
            let selected: Vec<&Rule> = rules.iter().filter(|rule| rule.stratum == stratum).collect();
            if selected.is_empty() { continue; }
            let has_negation = selected.iter().any(|rule| rule.body.iter().any(|literal| literal.negated));
            let barrier = if has_negation { self.state_digest_below(stratum, rules) } else { [0; 32] };
            let mut delta = carry_delta.clone();
            let mut stratum_new = BTreeSet::new();
            let mut round = 0;

            while !delta.is_empty() && round < max_rounds_per_stratum {
                round += 1;
                let snapshot = self.facts.clone();
                let mut next = BTreeSet::new();
                for rule in &selected {
                    let rule_has_negation = rule.body.iter().any(|literal| literal.negated);
                    let rule_barrier = if rule_has_negation { barrier } else { [0; 32] };
                    let stored_barrier = rule_has_negation.then_some(barrier);
                    let positives: Vec<usize> = rule.body.iter().enumerate()
                        .filter_map(|(index, literal)| (!literal.negated).then_some(index)).collect();
                    if positives.is_empty() {
                        self.pending_delta.extend(self.facts.keys().cloned());
                        return Err(CompileError::InvalidRule(rule.id.clone()));
                    }
                    for delta_pos in positives {
                        let mut matches = JoinMatches::new();
                        let context = RuleJoinContext { rule, delta_pos, snapshot: &snapshot, delta: &delta };
                        if let Err(error) = join(
                            &context, 0, &mut BTreeMap::new(), &mut Vec::new(),
                            &mut matches, &mut remaining_matches,
                        ) {
                            self.pending_delta.extend(self.facts.keys().cloned());
                            return Err(error);
                        }
                        for (bindings, parents) in matches {
                            let Some(fact) = ground(&rule.head, &bindings) else { continue };
                            if !fact_within_bounds(&fact) {
                                self.pending_delta.extend(self.facts.keys().cloned());
                                return Err(CompileError::InvalidRule(rule.id.clone()));
                            }
                            let hash = derived_hash(&rule.id, &fact, &parents, &rule_barrier);
                            if !self.proofs.contains_key(&hash) && self.proofs.len() >= MAX_STORED_PROOFS {
                                self.pending_delta.extend(self.facts.keys().cloned());
                                return Err(CompileError::InvalidRule("stored proof capacity exhausted".into()));
                            }
                            if self.facts.entry(fact.clone()).or_default().insert(hash) {
                                self.proofs.insert(hash, Proof { fact: fact.clone(), rule_id: Some(rule.id.clone()),
                                    parents, negation_barrier: stored_barrier, base_record: None, hash });
                                next.insert(fact.clone());
                                stratum_new.insert(fact);
                                derived += 1;
                            }
                        }
                    }
                }
                delta = next;
            }
            if !delta.is_empty() {
                // Evaluation is resumable: retry from the known facts on the next call.
                self.pending_delta.extend(self.facts.keys().cloned());
                return Err(CompileError::InvalidRule("fixed-point round budget exhausted".into()));
            }
            carry_delta.extend(stratum_new);
        }
        Ok(derived)
    }

    fn state_digest_below(&self, stratum: usize, rules: &[Rule]) -> [u8;32] {
        let predicate_strata: BTreeMap<&str, usize> = rules.iter()
            .map(|rule| (rule.head.predicate.as_str(), rule.stratum)).collect();
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-01101983-NEGATION-BARRIER-V2\0");
        h.update(&(stratum as u64).to_be_bytes());
        for (fact, hashes) in &self.facts {
            // Predicates with no defining rule are extensional (stratum zero).
            if predicate_strata.get(fact.predicate.as_str()).copied().unwrap_or(0) >= stratum {
                continue;
            }
            for hash in hashes {
                if self.proofs.contains_key(hash) {
                    h.update(&fact_digest(fact));
                    h.update(hash);
                }
            }
        }
        *h.finalize().as_bytes()
    }
    /// Verify a proof's content hash, parent chain and positive rule application.
    /// Rules with negation are deliberately rejected until authenticated
    /// non-membership witnesses are part of the proof format.
    /// Compatibility alias for integrity-only verification; does not establish
    /// that a Datalog rule was logically satisfied.
    pub fn verify_proof(&self, hash: &[u8;32]) -> bool {
        self.verify_integrity_chain(hash)
    }

    pub fn verify_proof_with_rules(&self, hash: &[u8;32], rules: &[Rule]) -> bool {
        verify_semantic_proof(*hash, &self.proofs, rules, &self.trusted_authorities,
            &mut BTreeSet::new(), &mut BTreeSet::new())
    }

    /// Join another node's proof state. The operation is set-union over
    /// independently verified proof DAGs, so repeated merges are idempotent.
    /// Negation-derived proofs are withheld because a local barrier digest is
    /// not a portable cryptographic non-membership witness.
    pub fn merge_peer_state(&mut self, peer: &PcasEngine, rules: &[Rule]) -> Result<usize, CompileError> {
        self.import_peer_proofs(peer.export_proofs(), rules)
    }

    pub fn provenance_root(&self) -> [u8; 32] {
        merkle_root(self.proofs.keys().copied().collect())
    }

    pub fn provenance_inclusion_proof(&self, hash: &[u8;32]) -> Option<ProvenanceMerkleProof> {
        let hashes: Vec<[u8;32]> = self.proofs.keys().copied().collect();
        let index = hashes.iter().position(|candidate| candidate == hash)?;
        Some(build_merkle_proof(&hashes, index))
    }

    pub fn facts(&self) -> Vec<Fact> { self.facts.keys().cloned().collect() }
    pub fn proofs(&self) -> Vec<Proof> { self.proofs.values().cloned().collect() }
    /// Verify only the stored hash/parent integrity chain. For logical validity,
    /// callers must use verify_proof_with_rules with the authoritative rule set.
    pub fn verify_integrity_chain(&self, hash: &[u8;32]) -> bool {
        self.verify_proof_inner(hash, &mut BTreeSet::new())
    }
    fn verify_proof_inner(&self, hash: &[u8;32], visiting: &mut BTreeSet<[u8;32]>) -> bool {
        if !visiting.insert(*hash) { return false; }
        let Some(p) = self.proofs.get(hash) else { return false };
        let valid = match &p.rule_id {
            None => p.parents.is_empty() && p.negation_barrier.is_none()
                && p.base_record.as_ref().is_some_and(|record| record.fact == p.fact && record.verify(&self.trusted_authorities) && source_hash(record) == *hash),
            Some(rule) => p.base_record.is_none()
                && derived_hash(rule,&p.fact,&p.parents,&p.negation_barrier.unwrap_or([0; 32]))==*hash
                && p.parents.iter().all(|parent| self.verify_proof_inner(parent, visiting)),
        };
        visiting.remove(hash);
        valid
    }
}

const PROVENANCE_MERKLE_LEAF_DOMAIN: &[u8] = b"KALKI-01101983-PROV-MERKLE-LEAF-V1\0";
const PROVENANCE_MERKLE_NODE_DOMAIN: &[u8] = b"KALKI-01101983-PROV-MERKLE-NODE-V1\0";
const PROVENANCE_MERKLE_EMPTY_DOMAIN: &[u8] = b"KALKI-01101983-PROV-MERKLE-EMPTY-V1\0";

fn merkle_leaf(hash: [u8;32]) -> [u8;32] {
    let mut h = blake3::Hasher::new();
    h.update(PROVENANCE_MERKLE_LEAF_DOMAIN);
    h.update(&hash);
    *h.finalize().as_bytes()
}
fn merkle_parent(left: [u8;32], right: [u8;32]) -> [u8;32] {
    let mut h = blake3::Hasher::new();
    h.update(PROVENANCE_MERKLE_NODE_DOMAIN);
    h.update(&left);
    h.update(&right);
    *h.finalize().as_bytes()
}
fn merkle_root(hashes: Vec<[u8;32]>) -> [u8;32] {
    if hashes.is_empty() {
        let mut h = blake3::Hasher::new();
        h.update(PROVENANCE_MERKLE_EMPTY_DOMAIN);
        return *h.finalize().as_bytes();
    }
    let mut level: Vec<[u8;32]> = hashes.into_iter().map(merkle_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).copied().unwrap_or(pair[0]);
            next.push(merkle_parent(pair[0], right));
        }
        level = next;
    }
    level[0]
}
fn build_merkle_proof(hashes: &[[u8;32]], index: usize) -> ProvenanceMerkleProof {
    let mut level: Vec<[u8;32]> = hashes.iter().copied().map(merkle_leaf).collect();
    let mut cursor = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sibling_index = if cursor.is_multiple_of(2) { cursor + 1 } else { cursor - 1 };
        siblings.push(level.get(sibling_index).copied().unwrap_or(level[cursor]));
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(merkle_parent(pair[0], pair.get(1).copied().unwrap_or(pair[0])));
        }
        cursor /= 2;
        level = next;
    }
    ProvenanceMerkleProof { leaf_index: index as u64, leaf_count: hashes.len() as u64, siblings }
}

pub fn verify_provenance_inclusion(
    hash: [u8;32],
    proof: &ProvenanceMerkleProof,
    expected_root: [u8;32],
) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count { return false; }
    let mut expected_levels = 0;
    let mut width = proof.leaf_count;
    while width > 1 { width = width.div_ceil(2); expected_levels += 1; }
    if proof.siblings.len() != expected_levels { return false; }
    let mut cursor = proof.leaf_index;
    let mut current = merkle_leaf(hash);
    for sibling in &proof.siblings {
        current = if cursor.is_multiple_of(2) { merkle_parent(current, *sibling) }
            else { merkle_parent(*sibling, current) };
        cursor /= 2;
    }
    current == expected_root
}

struct RuleJoinContext<'a> {
    rule: &'a Rule,
    delta_pos: usize,
    snapshot: &'a BTreeMap<Fact, BTreeSet<[u8; 32]>>,
    delta: &'a BTreeSet<Fact>,
}

fn join(
    context: &RuleJoinContext<'_>,
    position: usize,
    env: &mut RuleBindings,
    parents: &mut RuleParents,
    output: &mut JoinMatches,
    remaining_matches: &mut usize,
) -> Result<(), CompileError> {
    if position == context.rule.body.len() {
        if *remaining_matches == 0 {
            return Err(CompileError::InvalidRule("join match budget exhausted".into()));
        }
        *remaining_matches -= 1;
        output.push((env.clone(), parents.clone()));
        return Ok(());
    }
    let literal = &context.rule.body[position];
    if literal.negated {
        let found = context.snapshot.keys().any(|fact| unify(&literal.atom, fact, env).is_some());
        if !found {
            join(context, position + 1, env, parents, output, remaining_matches)?;
        }
        return Ok(());
    }
    for (fact, proofs) in context.snapshot {
        if position == context.delta_pos && !context.delta.contains(fact) { continue; }
        if let Some(next_env) = unify(&literal.atom, fact, env) {
            for proof in proofs {
                parents.push(*proof);
                let mut branch_env = next_env.clone();
                let result = join(context, position + 1, &mut branch_env, parents, output, remaining_matches);
                parents.pop();
                result?;
            }
        }
    }
    Ok(())
}

fn verify_semantic_proof(
    hash: [u8;32],
    proofs: &BTreeMap<[u8;32], Proof>,
    rules: &[Rule],
    trusted_authorities: &BTreeMap<[u8; 32], u64>,
    visiting: &mut BTreeSet<[u8;32]>,
    verified: &mut BTreeSet<[u8;32]>,
) -> bool {
    if verified.contains(&hash) { return true; }
    if visiting.len() >= MAX_PROOF_DEPTH || !visiting.insert(hash) { return false; }
    let Some(proof) = proofs.get(&hash) else {
        visiting.remove(&hash);
        return false;
    };
    if !fact_within_bounds(&proof.fact) || proof.parents.len() > MAX_PROOF_PARENTS {
        visiting.remove(&hash);
        return false;
    }
    let valid = match &proof.rule_id {
        None => proof.parents.is_empty()
            && proof.negation_barrier.is_none()
            && proof.base_record.as_ref().is_some_and(|record| record.fact == proof.fact && record.verify(trusted_authorities) && source_hash(record) == hash),
        Some(rule_id) => {
            let Some(rule) = rules.iter().find(|rule| &rule.id == rule_id) else {
                visiting.remove(&hash);
                return false;
            };
            if rule.body.iter().any(|literal| literal.negated) {
                visiting.remove(&hash);
                return false;
            }
            let positive: Vec<&Atom> = rule.body.iter().map(|literal| &literal.atom).collect();
            if positive.len() != proof.parents.len() || proof.base_record.is_some() {
                false
            } else {
                let mut env = BTreeMap::new();
                let mut parents_valid = true;
                for (atom, parent_hash) in positive.iter().zip(&proof.parents) {
                    let Some(parent) = proofs.get(parent_hash) else { parents_valid = false; break };
                    if !verify_semantic_proof(*parent_hash, proofs, rules, trusted_authorities, visiting, verified) {
                        parents_valid = false;
                        break;
                    }
                    let Some(next) = unify(atom, &parent.fact, &env) else {
                        parents_valid = false;
                        break;
                    };
                    env = next;
                }
                parents_valid
                    && ground(&rule.head, &env).as_ref() == Some(&proof.fact)
                    && proof.negation_barrier.is_none()
                    && derived_hash(rule_id, &proof.fact, &proof.parents, &[0; 32]) == hash
            }
        }
    };
    visiting.remove(&hash);
    if valid { verified.insert(hash); }
    valid
}

fn unify(pattern: &Atom, fact: &Fact, env: &RuleBindings) -> Option<RuleBindings> {
    if pattern.predicate != fact.predicate || pattern.terms.len() != fact.terms.len() { return None; }
    let mut next = env.clone();
    for (pattern_term, value) in pattern.terms.iter().zip(&fact.terms) {
        match pattern_term {
            Term::Const(constant) => {
                if !matches!(value, FactValue::Str(text) if text == constant) { return None; }
            }
            Term::Var(name) => {
                if let Some(existing) = next.get(name) {
                    if existing != value { return None; }
                } else {
                    next.insert(name.clone(), value.clone());
                }
            }
        }
    }
    Some(next)
}
fn ground(atom: &Atom, env: &RuleBindings) -> Option<Fact> {
    Some(Fact {
        predicate: atom.predicate.clone(),
        terms: atom.terms.iter().map(|term| match term {
            Term::Const(value) => Some(FactValue::Str(value.clone())),
            Term::Var(name) => env.get(name).cloned(),
        }).collect::<Option<Vec<_>>>()?,
    })
}
fn rules_digest(rules: &[Rule]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI-01101983-RULESET-V1\0");
    h.update(&(rules.len() as u64).to_be_bytes());
    for rule in rules {
        h.update(&(rule.id.len() as u64).to_be_bytes()); h.update(rule.id.as_bytes());
        encode_atom(&rule.head, &mut h);
        h.update(&(rule.body.len() as u64).to_be_bytes());
        for literal in &rule.body {
            h.update(&[u8::from(literal.negated)]);
            encode_atom(&literal.atom, &mut h);
        }
        h.update(&(rule.stratum as u64).to_be_bytes());
    }
    *h.finalize().as_bytes()
}

fn encode_atom(atom: &Atom, h: &mut blake3::Hasher) {
    h.update(&(atom.predicate.len() as u64).to_be_bytes()); h.update(atom.predicate.as_bytes());
    h.update(&(atom.terms.len() as u64).to_be_bytes());
    for term in &atom.terms {
        match term {
            Term::Var(name) => { h.update(&[0]); h.update(&(name.len() as u64).to_be_bytes()); h.update(name.as_bytes()); }
            Term::Const(value) => { h.update(&[1]); h.update(&(value.len() as u64).to_be_bytes()); h.update(value.as_bytes()); }
        }
    }
}

fn fact_within_bounds(fact: &Fact) -> bool {
    if fact.predicate.is_empty() || fact.predicate.len() > MAX_FACT_PREDICATE_BYTES
        || fact.terms.len() > MAX_FACT_TERMS { return false; }
    let mut total = fact.predicate.len();
    for value in &fact.terms {
        let size = match value {
            FactValue::Int(_) => 8,
            FactValue::Bytes(bytes) => bytes.len(),
            FactValue::Str(text) => text.len(),
        };
        if size > MAX_FACT_VALUE_BYTES { return false; }
        total = total.saturating_add(1 + 8 + size);
        if total > MAX_FACT_CANONICAL_BYTES { return false; }
    }
    true
}

fn encode_fact(f: &Fact, h: &mut blake3::Hasher) {
    h.update(&(f.predicate.len() as u64).to_be_bytes());
    h.update(f.predicate.as_bytes());
    h.update(&(f.terms.len() as u64).to_be_bytes());
    for term in &f.terms {
        match term {
            FactValue::Int(value) => {
                h.update(&[0]);
                h.update(&value.to_be_bytes());
            }
            FactValue::Bytes(value) => {
                h.update(&[1]);
                h.update(&(value.len() as u64).to_be_bytes());
                h.update(value);
            }
            FactValue::Str(value) => {
                h.update(&[2]);
                h.update(&(value.len() as u64).to_be_bytes());
                h.update(value.as_bytes());
            }
        }
    }
}
fn fact_digest(f:&Fact)->[u8;32] { let mut h=blake3::Hasher::new(); encode_fact(f,&mut h); *h.finalize().as_bytes() }
const BASE_FACT_DOMAIN: &[u8] = b"KALKI-01101983-SIGNED-EDB-V1\0";

fn base_signing_bytes(fact: &Fact, epoch: u64, author_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(BASE_FACT_DOMAIN); h.update(&epoch.to_be_bytes()); h.update(author_pubkey); encode_fact(fact, &mut h);
    h.finalize().as_bytes().to_vec()
}

fn source_hash(record: &SignedBaseFact) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI-01101983-EDB-RECORD-V1\0");
    h.update(&base_signing_bytes(&record.fact, record.epoch, &record.author_pubkey));
    h.update(&(record.signature.len() as u64).to_be_bytes()); h.update(&record.signature);
    *h.finalize().as_bytes()
}
fn derived_hash(rule:&str,f:&Fact,parents:&[[u8;32]],barrier:&[u8;32])->[u8;32] {
    let mut h=blake3::Hasher::new(); h.update(b"KALKI-01101983-IDB-V1\0");
    h.update(&(rule.len() as u64).to_be_bytes()); h.update(rule.as_bytes()); encode_fact(f,&mut h);
    h.update(&(parents.len() as u64).to_be_bytes()); for p in parents { h.update(p); }
    h.update(barrier); *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fact(p:&str, ts:&[&str])->Fact { Fact { predicate:p.into(), terms:ts.iter().map(|s|FactValue::Str((*s).to_string())).collect() } }
    fn signed_engine(seed: u8) -> (PcasEngine, SigningKey) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut engine = PcasEngine::default(); engine.register_source_authority(key.verifying_key().to_bytes());
        (engine, key)
    }
    fn add_base(engine: &mut PcasEngine, key: &SigningKey, p: &str, terms: &[&str]) {
        engine.insert_signed_base(SignedBaseFact::sign(fact(p, terms), 1, key)).unwrap();
    }
    #[test]
    fn source_authority_minimum_epoch_and_revocation_prune_derived_state() {
        let key = SigningKey::from_bytes(&[71; 32]);
        let rules = compile_rules("path(X,Y) :- edge(X,Y).").unwrap();
        let mut engine = PcasEngine::default();
        engine.register_source_authority_at_epoch(key.verifying_key().to_bytes(), 2).unwrap();

        let stale = SignedBaseFact::sign(fact("edge", &["a", "b"]), 1, &key);
        assert!(engine.insert_signed_base(stale).is_err());
        let current = SignedBaseFact::sign(fact("edge", &["a", "b"]), 2, &key);
        engine.insert_signed_base(current).unwrap();
        assert_eq!(engine.evaluate(&rules, 8).unwrap(), 1);
        assert!(engine.facts().iter().any(|f| f.predicate == "path"));

        let removed = engine.register_source_authority_at_epoch(key.verifying_key().to_bytes(), 3).unwrap();
        assert_eq!(removed, 2, "epoch advance removes base and derived proof");
        assert!(engine.facts().is_empty());
        assert!(engine.register_source_authority_at_epoch(key.verifying_key().to_bytes(), 2).is_err());

        engine.register_source_authority(key.verifying_key().to_bytes());
        let valid_again = SignedBaseFact::sign(fact("edge", &["c", "d"]), 3, &key);
        engine.insert_signed_base(valid_again).unwrap();
        assert_eq!(engine.revoke_source_authority(key.verifying_key().to_bytes()), 1);
        assert!(engine.facts().is_empty());
    }

    #[test]
    fn signed_base_and_peer_proofs_enforce_structural_bounds() {
        let key = SigningKey::from_bytes(&[67; 32]);
        let mut engine = PcasEngine::default();
        engine.register_source_authority(key.verifying_key().to_bytes());
        let oversized = Fact {
            predicate: "payload".into(),
            terms: vec![FactValue::Bytes(vec![0; MAX_FACT_VALUE_BYTES + 1])],
        };
        let signed = SignedBaseFact::sign(oversized, 1, &key);
        assert!(engine.insert_signed_base(signed).is_err());
        assert!(engine.facts().is_empty());
    }

    #[test]
    fn typed_fact_values_have_distinct_canonical_hashes_and_preserve_types_through_rules() {
        let integer = Fact { predicate: "value".into(), terms: vec![FactValue::Int(1)] };
        let bytes = Fact { predicate: "value".into(), terms: vec![FactValue::Bytes(vec![b'1'])] };
        let string = Fact { predicate: "value".into(), terms: vec![FactValue::Str("1".into())] };
        assert_ne!(fact_digest(&integer), fact_digest(&bytes));
        assert_ne!(fact_digest(&integer), fact_digest(&string));
        assert_ne!(fact_digest(&bytes), fact_digest(&string));
        assert_eq!(BTreeSet::from([integer.clone(), bytes.clone(), string.clone()]).len(), 3);
        for fact in [&integer, &bytes, &string] {
            let encoded = postcard::to_allocvec(fact).unwrap();
            let decoded: Fact = postcard::from_bytes(&encoded).unwrap();
            assert_eq!(&decoded, fact);
        }

        let rules = compile_rules("path(X,Y) :- edge(X,Y).").unwrap();
        let (mut engine, key) = signed_engine(68);
        let typed_edge = Fact {
            predicate: "edge".into(),
            terms: vec![FactValue::Int(-7), FactValue::Bytes(vec![0, 255, 17])],
        };
        engine.insert_signed_base(SignedBaseFact::sign(typed_edge, 1, &key)).unwrap();
        engine.evaluate(&rules, 8).unwrap();
        assert!(engine.facts().contains(&Fact {
            predicate: "path".into(),
            terms: vec![FactValue::Int(-7), FactValue::Bytes(vec![0, 255, 17])],
        }));
    }

    #[test]
    fn new_negative_evidence_retracts_prior_stratified_conclusion() {
        let rules = compile_rules("safe(X) :- node(X), not blocked(X).").unwrap();
        let (mut engine, key) = signed_engine(69);
        add_base(&mut engine, &key, "node", &["n1"]);
        engine.evaluate(&rules, 16).unwrap();
        assert!(engine.facts().contains(&fact("safe", &["n1"])));

        add_base(&mut engine, &key, "blocked", &["n1"]);
        engine.evaluate(&rules, 16).unwrap();
        assert!(!engine.facts().contains(&fact("safe", &["n1"])));
    }

    #[test]
    fn repeated_evaluation_is_incremental_and_rule_changes_rebuild_idb() {
        let rules = compile_rules("path(X,Y) :- edge(X,Y). path(X,Z) :- edge(X,Y), path(Y,Z).").unwrap();
        let (mut engine, key) = signed_engine(70);
        add_base(&mut engine, &key, "edge", &["a", "b"]);
        assert!(engine.evaluate(&rules, 16).unwrap() > 0);
        let first_root = engine.provenance_root();
        assert_eq!(engine.evaluate(&rules, 16).unwrap(), 0);
        assert_eq!(engine.provenance_root(), first_root);

        add_base(&mut engine, &key, "edge", &["b", "c"]);
        assert!(engine.evaluate(&rules, 16).unwrap() > 0);
        assert!(engine.facts().contains(&fact("path", &["a", "c"])));

        let changed_rules = compile_rules("reachable(X,Y) :- edge(X,Y).").unwrap();
        engine.evaluate(&changed_rules, 16).unwrap();
        assert!(!engine.facts().iter().any(|item| item.predicate == "path"));
        assert!(engine.facts().contains(&fact("reachable", &["a", "b"])));
    }

    #[test]
    fn rejects_base_facts_without_trusted_authority_or_valid_signature() {
        let key = SigningKey::from_bytes(&[77; 32]);
        let record = SignedBaseFact::sign(fact("edge", &["a", "b"]), 1, &key);
        let mut untrusted = PcasEngine::default();
        assert!(untrusted.insert_signed_base(record.clone()).is_err());
        assert!(untrusted.facts().is_empty());

        let mut trusted = PcasEngine::default();
        trusted.register_source_authority(key.verifying_key().to_bytes());
        let mut forged = record;
        forged.signature[0] ^= 0x80;
        assert!(trusted.insert_signed_base(forged).is_err());
        assert!(trusted.facts().is_empty());
    }

    #[test]
    fn serialized_peer_proof_dag_is_independently_verified_and_tampering_is_atomic() {
        let rules = compile_rules("path(X,Y) :- edge(X,Y).").unwrap();
        let (mut source, key) = signed_engine(78);
        add_base(&mut source, &key, "edge", &["a", "b"]);
        source.evaluate(&rules, 8).unwrap();
        let encoded = postcard::to_allocvec(&source.export_proofs()).unwrap();
        let received: Vec<Proof> = postcard::from_bytes(&encoded).unwrap();

        let mut receiver = PcasEngine::default();
        receiver.register_source_authority(key.verifying_key().to_bytes());
        assert_eq!(receiver.import_peer_proofs(received.clone(), &rules).unwrap(), 2);
        assert_eq!(receiver.facts(), source.facts());

        let mut forged = received;
        let derived = forged.iter_mut().find(|proof| proof.rule_id.is_some()).unwrap();
        derived.fact.terms[0] = "forged".into();
        let mut clean_receiver = PcasEngine::default();
        clean_receiver.register_source_authority(key.verifying_key().to_bytes());
        assert!(clean_receiver.import_peer_proofs(forged, &rules).is_err());
        assert!(clean_receiver.facts().is_empty());
        assert!(clean_receiver.proofs().is_empty());
    }

    #[test]
    fn compiles_multi_rule_horn_clauses_and_stratifies_negation() {
        let rules=compile_rules("compromised(X) :- connected(X, Y), infected(Y), not isolated(X).").unwrap();
        assert_eq!(rules[0].stratum,1);
        assert_eq!(rules[0].body.len(),3);
        assert!(compile_rules("bad(X) :- not good(X).").is_err());
    }
    #[test]
    fn rejects_unstratifiable_negative_cycle() {
        assert_eq!(compile_rules("p(X) :- q(X), not r(X). r(X) :- p(X)."),
            Err(CompileError::UnstratifiedNegation));
    }

    #[test]
    fn join_expansion_budget_fails_closed_and_preserves_retry_delta() {
        let rules = compile_rules("pair(X,Y) :- item(X), item(Y).").unwrap();
        let (mut engine, key) = signed_engine(88);
        for index in 0..320 {
            let value = index.to_string();
            let record = SignedBaseFact::sign(fact("item", &[value.as_str()]), 1, &key);
            engine.insert_signed_base(record).unwrap();
        }
        let error = engine.evaluate(&rules, 8).unwrap_err();
        assert!(matches!(error, CompileError::InvalidRule(message) if message.contains("join match budget")));
        assert_eq!(engine.facts().len(), 320, "no partial derived state may be committed on an over-budget join");
        assert_eq!(engine.pending_delta.len(), 320, "failed evaluation must remain retryable after the rule or budget changes");
    }
    #[test]
    fn split_brain_positive_crdt_merge_converges_and_is_idempotent() {
        let rules = compile_rules(
            "path(X,Y) :- edge(X,Y). path(X,Z) :- edge(X,Y), path(Y,Z)."
        ).unwrap();
        let (mut left, left_key) = signed_engine(31);
        let (mut right, right_key) = signed_engine(32);
        left.register_source_authority(right_key.verifying_key().to_bytes());
        right.register_source_authority(left_key.verifying_key().to_bytes());
        add_base(&mut left, &left_key, "edge", &["a", "b"]);
        add_base(&mut right, &right_key, "edge", &["b", "c"]);
        left.evaluate(&rules, 64).unwrap();
        right.evaluate(&rules, 64).unwrap();

        left.merge_peer_state(&right, &rules).unwrap();
        right.merge_peer_state(&left, &rules).unwrap();
        left.evaluate(&rules, 64).unwrap();
        right.evaluate(&rules, 64).unwrap();
        assert_eq!(left.facts(), right.facts());
        assert_eq!(left.proofs(), right.proofs());
        let count = left.merge_peer_state(&right, &rules).unwrap();
        assert_eq!(count, 0);
        for proof in left.proofs() {
            assert!(left.verify_proof_with_rules(&proof.hash, &rules));
        }
        assert!(left.facts().contains(&fact("path", &["a", "c"])));
        assert_eq!(left.provenance_root(), right.provenance_root());
        let proof_hash = left.proofs()[0].hash;
        let inclusion = left.provenance_inclusion_proof(&proof_hash).unwrap();
        assert!(verify_provenance_inclusion(proof_hash, &inclusion, left.provenance_root()));
        let mut altered = inclusion.clone();
        altered.leaf_index = altered.leaf_count;
        assert!(!verify_provenance_inclusion(proof_hash, &altered, left.provenance_root()));
    }

    #[test]
    fn peer_merge_rejects_negation_without_authenticated_non_membership_proof() {
        let rules = compile_rules("safe(X) :- node(X), not blocked(X).").unwrap();
        let (mut left, left_key) = signed_engine(41);
        let (mut right, right_key) = signed_engine(42);
        left.register_source_authority(right_key.verifying_key().to_bytes());
        right.register_source_authority(left_key.verifying_key().to_bytes());
        add_base(&mut right, &right_key, "node", &["n1"]);
        right.evaluate(&rules, 16).unwrap();
        left.merge_peer_state(&right, &rules).unwrap();
        assert!(!left.facts().contains(&fact("safe", &["n1"])));
    }

    #[test]
    fn derives_and_verifies_provenance_with_stratified_negation() {
        let rules=compile_rules("compromised(X) :- connected(X, Y), infected(Y), not isolated(X).").unwrap();
        let (mut e, key) = signed_engine(1);
        add_base(&mut e, &key, "connected", &["node-a","node-b"]);
        add_base(&mut e, &key, "infected", &["node-b"]);
        e.evaluate(&rules,64).unwrap();
        let target=fact("compromised",&["node-a"]);
        assert!(e.facts().contains(&target));
        let proofs=e.proofs();
        let derived=proofs.iter().find(|p|p.fact==target).unwrap();
        assert!(e.verify_integrity_chain(&derived.hash));
        assert!(!e.verify_proof_with_rules(&derived.hash, &rules), "negation is not portable without a non-membership witness");
        let (mut e2, key2) = signed_engine(2);
        add_base(&mut e2, &key2, "connected", &["node-a","node-b"]);
        add_base(&mut e2, &key2, "infected", &["node-b"]);
        add_base(&mut e2, &key2, "isolated", &["node-a"]);
        e2.evaluate(&rules,64).unwrap();
        assert!(!e2.facts().contains(&target));
    }
}
