//! Deterministic stratified semi-naive Datalog evaluator.
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
const FACT_DOMAIN: &[u8] = b"KALKI-DATALOG-FACT-V1\0";
const STATE_DOMAIN: &[u8] = b"KALKI-DATALOG-STATE-V1\0";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Term { Int(i64), Bytes(Vec<u8>), Symbol(u64) }
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fact { pub predicate: u64, pub terms: Vec<Term> }
impl Fact {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Hasher::new(); h.update(FACT_DOMAIN);
        h.update(&self.predicate.to_be_bytes()); h.update(&(self.terms.len() as u64).to_be_bytes());
        for t in &self.terms { match t {
            Term::Int(v) => { h.update(&[0]); h.update(&v.to_be_bytes()); }
            Term::Bytes(v) => { h.update(&[1]); h.update(&(v.len() as u64).to_be_bytes()); h.update(v); }
            Term::Symbol(v) => { h.update(&[2]); h.update(&v.to_be_bytes()); }
        }}
        *h.finalize().as_bytes()
    }
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PatternTerm { Const(Term), Var(u32) }
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Atom { pub predicate: u64, pub terms: Vec<PatternTerm> }
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Literal { Positive(Atom), Negative(Atom) }
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Rule { pub id: u32, pub head: Atom, pub body: Vec<Literal> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatalogError { DuplicateRule(u32), UnsafeRule(u32), UnstratifiableNegation, IterationLimit }

#[derive(Clone, Debug, Default)]
pub struct DatalogEngine {
    relations: BTreeMap<u64, BTreeSet<Fact>>,
    rules: Vec<Rule>,
    strata: BTreeMap<u64, u32>,
    derivations: BTreeMap<Fact, BTreeSet<u32>>,
}
impl DatalogEngine {
    pub fn new() -> Self { Self::default() }
    pub fn add_rule(&mut self, rule: Rule) -> Result<(), DatalogError> {
        if self.rules.iter().any(|r| r.id == rule.id) { return Err(DatalogError::DuplicateRule(rule.id)); }
        if !is_safe(&rule) { return Err(DatalogError::UnsafeRule(rule.id)); }
        self.rules.push(rule); self.rules.sort_by_key(|r| r.id); self.strata.clear(); Ok(())
    }
    pub fn insert_base_fact(&mut self, fact: Fact) -> bool {
        self.relations.entry(fact.predicate).or_default().insert(fact)
    }
    pub fn facts(&self, predicate: u64) -> Option<&BTreeSet<Fact>> { self.relations.get(&predicate) }
    pub fn all_facts(&self) -> impl Iterator<Item=&Fact> { self.relations.values().flat_map(|v| v.iter()) }
    pub fn derivation_rules(&self, fact: &Fact) -> Option<&BTreeSet<u32>> { self.derivations.get(fact) }
    pub fn predicate_strata(&self) -> &BTreeMap<u64,u32> { &self.strata }

    pub fn run_fixpoint(&mut self, max_rounds: usize) -> Result<usize,DatalogError> {
        self.strata = compute_strata(&self.rules, self.relations.keys().copied())?;
        let max_stratum = self.strata.values().copied().max().unwrap_or(0);
        let mut rounds = 0usize;
        for stratum in 0..=max_stratum {
            let mut delta: BTreeMap<u64,BTreeSet<Fact>> = self.relations.iter()
                .filter(|(p,_)| self.strata.get(p).copied().unwrap_or(0)==stratum)
                .map(|(p,fs)| (*p,fs.clone())).collect();
            let rules: Vec<Rule> = self.rules.iter()
                .filter(|r| self.strata.get(&r.head.predicate).copied().unwrap_or(0)==stratum)
                .cloned().collect();
            let mut seeded = BTreeSet::new();
            loop {
                if rounds >= max_rounds { return Err(DatalogError::IterationLimit); }
                rounds += 1;
                let mut candidates: BTreeMap<Fact,BTreeSet<u32>> = BTreeMap::new();
                for rule in &rules {
                    let pivots: Vec<usize> = rule.body.iter().enumerate().filter_map(|(i,l)| match l {
                        Literal::Positive(a) if self.strata.get(&a.predicate).copied().unwrap_or(0)==stratum => Some(i),
                        _ => None,
                    }).collect();
                    if pivots.is_empty() {
                        if seeded.insert(rule.id) {
                            for f in derive_rule(rule,&self.relations,None) { candidates.entry(f).or_default().insert(rule.id); }
                        }
                    } else {
                        for pivot in pivots {
                            let atom = match &rule.body[pivot] { Literal::Positive(a)=>a, _=>unreachable!() };
                            if let Some(d) = delta.get(&atom.predicate) {
                                for f in derive_rule(rule,&self.relations,Some((pivot,d))) {
                                    candidates.entry(f).or_default().insert(rule.id);
                                }
                            }
                        }
                    }
                }
                let mut next: BTreeMap<u64,BTreeSet<Fact>> = BTreeMap::new();
                for (fact,rule_ids) in candidates {
                    if self.relations.entry(fact.predicate).or_default().insert(fact.clone()) {
                        next.entry(fact.predicate).or_default().insert(fact.clone());
                        self.derivations.entry(fact).or_default().extend(rule_ids);
                    }
                }
                if next.is_empty() { break; }
                delta = next;
            }
        }
        Ok(rounds)
    }
    pub fn state_root(&self) -> [u8;32] {
        let mut h=Hasher::new(); h.update(STATE_DOMAIN);
        for fact in self.all_facts() { h.update(&fact.digest()); }
        *h.finalize().as_bytes()
    }
}

fn is_safe(rule:&Rule)->bool {
    let mut bound=BTreeSet::new();
    for l in &rule.body { if let Literal::Positive(a)=l {
        for t in &a.terms { if let PatternTerm::Var(v)=t { bound.insert(*v); } }
    }}
    for t in &rule.head.terms { if let PatternTerm::Var(v)=t { if !bound.contains(v) { return false; } } }
    for l in &rule.body { if let Literal::Negative(a)=l {
        for t in &a.terms { if let PatternTerm::Var(v)=t { if !bound.contains(v) { return false; } } }
    }}
    true
}
fn compute_strata(rules:&[Rule], base:impl Iterator<Item=u64>)->Result<BTreeMap<u64,u32>,DatalogError> {
    let mut s:BTreeMap<u64,u32>=BTreeMap::new();
    for p in base { s.entry(p).or_insert(0u32); }
    for r in rules { s.entry(r.head.predicate).or_insert(0);
        for l in &r.body { let p=match l { Literal::Positive(a)|Literal::Negative(a)=>a.predicate }; s.entry(p).or_insert(0); }
    }
    let limit=s.len().saturating_mul(s.len().saturating_add(1)).max(1);
    for _ in 0..limit {
        let mut changed=false;
        for r in rules {
            let mut required=0u32;
            for l in &r.body {
                let (a,neg)=match l { Literal::Positive(a)=>(a,false),Literal::Negative(a)=>(a,true) };
                let dep=s.get(&a.predicate).copied().unwrap_or(0u32).checked_add(if neg { 1u32 } else { 0u32 })
                    .ok_or(DatalogError::UnstratifiableNegation)?;
                required=required.max(dep);
            }
            let head=s.entry(r.head.predicate).or_insert(0);
            if *head<required { *head=required; changed=true; }
        }
        if !changed { return Ok(s); }
    }
    Err(DatalogError::UnstratifiableNegation)
}
type Binding=BTreeMap<u32,Term>;
fn unify(a:&Atom,f:&Fact,initial:&Binding)->Option<Binding> {
    if a.predicate!=f.predicate || a.terms.len()!=f.terms.len() { return None; }
    let mut b=initial.clone();
    for (p,v) in a.terms.iter().zip(&f.terms) { match p {
        PatternTerm::Const(expected) if expected!=v => return None,
        PatternTerm::Const(_) => {},
        PatternTerm::Var(id) => match b.get(id) {
            Some(old) if old!=v => return None,
            Some(_) => {},
            None => { b.insert(*id,v.clone()); }
        }
    }}
    Some(b)
}
fn derive_rule(rule:&Rule,relations:&BTreeMap<u64,BTreeSet<Fact>>,pivot:Option<(usize,&BTreeSet<Fact>)>)->BTreeSet<Fact> {
    let positives:Vec<(usize,&Atom)>=rule.body.iter().enumerate().filter_map(|(i,l)|
        if let Literal::Positive(a)=l {Some((i,a))} else {None}).collect();
    let mut bindings=vec![Binding::new()];
    for (i,a) in positives {
        let source=match pivot { Some((pi,d)) if pi==i=>Some(d), _=>relations.get(&a.predicate) };
        let Some(source)=source else { return BTreeSet::new(); };
        let mut next=Vec::new();
        for b in &bindings { for f in source { if let Some(m)=unify(a,f,b) { next.push(m); } } }
        bindings=next; if bindings.is_empty() { return BTreeSet::new(); }
    }
    let mut out=BTreeSet::new();
    'binding: for b in bindings {
        for l in &rule.body { if let Literal::Negative(a)=l {
            if relations.get(&a.predicate).is_some_and(|fs| fs.iter().any(|f|unify(a,f,&b).is_some())) { continue 'binding; }
        }}
        let mut terms=Vec::with_capacity(rule.head.terms.len());
        for t in &rule.head.terms { match t {
            PatternTerm::Const(v)=>terms.push(v.clone()),
            PatternTerm::Var(id)=>match b.get(id) { Some(v)=>terms.push(v.clone()),None=>continue 'binding }
        }}
        out.insert(Fact{predicate:rule.head.predicate,terms});
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(id:u32)->PatternTerm { PatternTerm::Var(id) }
    fn c(id:u64)->PatternTerm { PatternTerm::Const(Term::Symbol(id)) }
    fn atom(p:u64,terms:Vec<PatternTerm>)->Atom { Atom{predicate:p,terms} }
    fn fact(p:u64,terms:Vec<Term>)->Fact { Fact{predicate:p,terms} }

    #[test] fn transitive_closure_uses_delta_rounds() {
        let mut db=DatalogEngine::new();
        db.insert_base_fact(fact(1,vec![Term::Symbol(1),Term::Symbol(2)]));
        db.insert_base_fact(fact(1,vec![Term::Symbol(2),Term::Symbol(3)]));
        db.insert_base_fact(fact(1,vec![Term::Symbol(3),Term::Symbol(4)]));
        db.add_rule(Rule{id:10,head:atom(2,vec![v(0),v(1)]),body:vec![Literal::Positive(atom(1,vec![v(0),v(1)]))]}).unwrap();
        db.add_rule(Rule{id:11,head:atom(2,vec![v(0),v(2)]),body:vec![
            Literal::Positive(atom(2,vec![v(0),v(1)])),Literal::Positive(atom(1,vec![v(1),v(2)]))]}).unwrap();
        db.run_fixpoint(32).unwrap();
        let reach=db.facts(2).unwrap();
        assert_eq!(reach.len(),6);
        assert!(reach.contains(&fact(2,vec![Term::Symbol(1),Term::Symbol(4)])));
    }
    #[test] fn stratified_negation_runs_after_lower_stratum() {
        let mut db=DatalogEngine::new();
        db.insert_base_fact(fact(1,vec![Term::Symbol(7)]));
        db.add_rule(Rule{id:1,head:atom(2,vec![v(0)]),body:vec![
            Literal::Positive(atom(1,vec![v(0)])),Literal::Negative(atom(3,vec![v(0)]))]}).unwrap();
        db.add_rule(Rule{id:2,head:atom(3,vec![c(9)]),body:vec![]}).unwrap();
        db.run_fixpoint(16).unwrap();
        assert!(db.facts(2).unwrap().contains(&fact(2,vec![Term::Symbol(7)])));
        assert_eq!(db.predicate_strata().get(&2),Some(&1));
    }
    #[test] fn rejects_unsafe_rule_and_negative_cycle() {
        let mut db=DatalogEngine::new();
        assert_eq!(db.add_rule(Rule{id:1,head:atom(2,vec![v(9)]),body:vec![
            Literal::Negative(atom(3,vec![v(9)]))]}),Err(DatalogError::UnsafeRule(1)));
        db.add_rule(Rule{id:2,head:atom(1,vec![]),body:vec![Literal::Negative(atom(2,vec![]))]}).unwrap();
        db.add_rule(Rule{id:3,head:atom(2,vec![]),body:vec![Literal::Negative(atom(1,vec![]))]}).unwrap();
        assert_eq!(db.run_fixpoint(32),Err(DatalogError::UnstratifiableNegation));
    }
    #[test] fn three_way_join_derives_only_matching_bindings() {
        let mut db=DatalogEngine::new();
        db.insert_base_fact(fact(1,vec![Term::Symbol(1),Term::Symbol(2)]));
        db.insert_base_fact(fact(2,vec![Term::Symbol(2),Term::Symbol(3)]));
        db.insert_base_fact(fact(3,vec![Term::Symbol(3),Term::Symbol(4)]));
        db.insert_base_fact(fact(3,vec![Term::Symbol(99),Term::Symbol(100)]));
        db.add_rule(Rule{id:30,head:atom(4,vec![v(0),v(3)]),body:vec![
            Literal::Positive(atom(1,vec![v(0),v(1)])),
            Literal::Positive(atom(2,vec![v(1),v(2)])),
            Literal::Positive(atom(3,vec![v(2),v(3)])),
        ]}).unwrap();
        db.run_fixpoint(16).unwrap();
        let result=db.facts(4).unwrap();
        assert_eq!(result.len(),1);
        assert!(result.contains(&fact(4,vec![Term::Symbol(1),Term::Symbol(4)])));
    }
    #[test] fn root_is_insertion_order_independent() {
        let a=fact(1,vec![Term::Int(4)]); let b=fact(1,vec![Term::Bytes(vec![0,1,2])]);
        let mut x=DatalogEngine::new(); let mut y=DatalogEngine::new();
        x.insert_base_fact(a.clone());x.insert_base_fact(b.clone());
        y.insert_base_fact(b);y.insert_base_fact(a);
        assert_eq!(x.state_root(),y.state_root());
    }
}


/// Independent rule re-verification for signed derivation records.
pub mod provenance;
