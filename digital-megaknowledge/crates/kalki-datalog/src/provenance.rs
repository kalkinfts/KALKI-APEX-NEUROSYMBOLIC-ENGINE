//! Independent verification of one Datalog derivation step.
use super::{unify,Atom,Binding,DatalogEngine,Fact,Literal,Rule};
use blake3::Hasher;
use std::collections::{BTreeMap,BTreeSet};

const PROVENANCE_DOMAIN:&[u8]=b"KALKI-DATALOG-PROVENANCE-V1\0";

#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord)]
pub struct ProvenanceRecord {
    pub fact:Fact,
    pub rule_id:u32,
    pub parent_hashes:BTreeSet<[u8;32]>,
    pub epoch:u64,
}
impl ProvenanceRecord {
    pub fn compute_digest(&self)->[u8;32] {
        let mut h=Hasher::new(); h.update(PROVENANCE_DOMAIN);
        h.update(&self.epoch.to_be_bytes()); h.update(&self.rule_id.to_be_bytes());
        for parent in &self.parent_hashes { h.update(parent); }
        h.update(&self.fact.digest()); *h.finalize().as_bytes()
    }
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum VerificationError {
    EpochViolation,
    DigestMismatch,
    MissingRule(u32),
    MissingParentFact([u8;32]),
    InvalidRuleDerivation,
}

/// Resolve the exact parent facts, re-run the referenced rule over those
/// positive premises, and evaluate negation against the verifier's full state.
pub fn verify_provenance_step(
    engine:&DatalogEngine,
    record:&ProvenanceRecord,
    claimed_digest:&[u8;32],
    current_epoch:u64,
)->Result<(),VerificationError> {
    if record.epoch>current_epoch { return Err(VerificationError::EpochViolation); }
    if &record.compute_digest()!=claimed_digest { return Err(VerificationError::DigestMismatch); }
    let rule=engine.rules.iter().find(|rule|rule.id==record.rule_id)
        .ok_or(VerificationError::MissingRule(record.rule_id))?;

    let known:BTreeMap<[u8;32],&Fact>=engine.all_facts().map(|fact|(fact.digest(),fact)).collect();
    let mut parents_by_predicate:BTreeMap<u64,BTreeSet<Fact>>=BTreeMap::new();
    for digest in &record.parent_hashes {
        let fact=known.get(digest).ok_or(VerificationError::MissingParentFact(*digest))?;
        parents_by_predicate.entry(fact.predicate).or_default().insert((**fact).clone());
    }
    if rederive_exact(rule,&parents_by_predicate,&engine.relations)
        .into_iter().any(|(fact,parents)|fact==record.fact && parents==record.parent_hashes) {
        Ok(())
    } else {
        Err(VerificationError::InvalidRuleDerivation)
    }
}

fn rederive_exact(
    rule:&Rule,
    positive_facts:&BTreeMap<u64,BTreeSet<Fact>>,
    all_facts:&BTreeMap<u64,BTreeSet<Fact>>,
)->Vec<(Fact,BTreeSet<[u8;32]>)> {
    let positives:Vec<&Atom>=rule.body.iter().filter_map(|literal|
        if let Literal::Positive(atom)=literal {Some(atom)} else {None}).collect();
    let mut bindings:Vec<(Binding,BTreeSet<[u8;32]>)>=vec![(Binding::new(),BTreeSet::new())];
    for atom in positives {
        let Some(facts)=positive_facts.get(&atom.predicate) else {return Vec::new();};
        let mut next=Vec::new();
        for (binding,used) in &bindings {
            for fact in facts {
                if let Some(matched)=unify(atom,fact,binding) {
                    let mut parent_set=used.clone(); parent_set.insert(fact.digest());
                    next.push((matched,parent_set));
                }
            }
        }
        bindings=next;
        if bindings.is_empty(){return Vec::new();}
    }
    let mut output=Vec::new();
    'binding: for (binding,parents) in bindings {
        for literal in &rule.body {
            if let Literal::Negative(atom)=literal {
                if all_facts.get(&atom.predicate).is_some_and(|facts|
                    facts.iter().any(|fact|unify(atom,fact,&binding).is_some())) {
                    continue 'binding;
                }
            }
        }
        let mut terms=Vec::with_capacity(rule.head.terms.len());
        for term in &rule.head.terms {
            match term {
                super::PatternTerm::Const(value)=>terms.push(value.clone()),
                super::PatternTerm::Var(id)=>match binding.get(id) {
                    Some(value)=>terms.push(value.clone()),
                    None=>continue 'binding,
                }
            }
        }
        output.push((Fact{predicate:rule.head.predicate,terms},parents));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PatternTerm,Term};

    fn v(id:u32)->PatternTerm { PatternTerm::Var(id) }
    fn atom(predicate:u64,terms:Vec<PatternTerm>)->Atom { Atom{predicate,terms} }
    fn fact(predicate:u64,a:u64,b:u64)->Fact {
        Fact{predicate,terms:vec![Term::Symbol(a),Term::Symbol(b)]}
    }

    #[test]
    fn independently_reverifies_exact_parent_facts_and_rule_output() {
        let mut engine=DatalogEngine::new();
        let edge12=fact(1,1,2); let edge23=fact(1,2,3);
        engine.insert_base_fact(edge12.clone()); engine.insert_base_fact(edge23.clone());
        engine.add_rule(Rule{id:1,head:atom(2,vec![v(0),v(1)]),
            body:vec![Literal::Positive(atom(1,vec![v(0),v(1)]))]}).unwrap();
        engine.add_rule(Rule{id:2,head:atom(2,vec![v(0),v(2)]),
            body:vec![Literal::Positive(atom(2,vec![v(0),v(1)])),
                      Literal::Positive(atom(1,vec![v(1),v(2)]))]}).unwrap();
        engine.run_fixpoint(64).unwrap();
        let reach12=fact(2,1,2);
        let derived=fact(2,1,3);
        let record=ProvenanceRecord{
            fact:derived.clone(),rule_id:2,
            parent_hashes:BTreeSet::from([reach12.digest(),edge23.digest()]),epoch:4,
        };
        let digest=record.compute_digest();
        assert_eq!(verify_provenance_step(&engine,&record,&digest,4),Ok(()));
        assert_eq!(verify_provenance_step(&engine,&record,&digest,3),Err(VerificationError::EpochViolation));
        let mut wrong=record.clone(); wrong.fact=fact(2,1,99);
        assert_eq!(verify_provenance_step(&engine,&wrong,&digest,4),Err(VerificationError::DigestMismatch));
        let mut missing=record.clone(); missing.parent_hashes=BTreeSet::from([[0xAA;32]]);
        let missing_digest=missing.compute_digest();
        assert_eq!(verify_provenance_step(&engine,&missing,&missing_digest,4),Err(VerificationError::MissingParentFact([0xAA;32])));
    }

    #[test]
    fn rechecks_stratified_negation_against_full_verified_state() {
        let mut engine=DatalogEngine::new();
        let source=Fact{predicate:10,terms:vec![Term::Symbol(1)]};
        engine.insert_base_fact(source.clone());
        engine.add_rule(Rule{id:10,head:atom(11,vec![v(0)]),body:vec![
            Literal::Positive(atom(10,vec![v(0)])),
            Literal::Negative(atom(12,vec![v(0)])),
        ]}).unwrap();
        engine.run_fixpoint(32).unwrap();
        let fact=Fact{predicate:11,terms:vec![Term::Symbol(1)]};
        let record=ProvenanceRecord{fact,rule_id:10,parent_hashes:BTreeSet::from([source.digest()]),epoch:1};
        assert_eq!(verify_provenance_step(&engine,&record,&record.compute_digest(),1),Ok(()));
    }
}
