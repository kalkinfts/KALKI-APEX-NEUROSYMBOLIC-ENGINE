//! Deterministic, bounded Datalog evaluation for domain 01101983.
//!
//! This crate deliberately separates logical derivation from frame-origin
//! authentication. It implements recursive Horn-rule evaluation with shared
//! variable bindings across every premise. It is not a consensus or transport
//! implementation.

use std::collections::{BTreeMap, BTreeSet};

pub const DOMAIN_ID: u32 = 0x0110_1983;
pub const DOMAIN_TAG: &[u8] = b"01101983";
pub const DEFAULT_MAX_ROUNDS: usize = 10_000;
pub const DEFAULT_MAX_FACTS: usize = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    Var(String),
    Atom(String),
    Int(i64),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fact {
    pub predicate: String,
    pub args: Vec<Term>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub head: Fact,
    pub body: Vec<Fact>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    EmptyPredicate,
    UnsafeHeadVariable(String),
    RoundLimitExceeded(usize),
    FactLimitExceeded(usize),
    BindingLimitExceeded(usize),
}

pub type Substitution = BTreeMap<String, Term>;

fn resolve(term: &Term, env: &Substitution) -> Term {
    match term {
        Term::Var(name) => match env.get(name) {
            Some(bound) if bound != term => resolve(bound, env),
            _ => term.clone(),
        },
        other => other.clone(),
    }
}

fn occurs(name: &str, term: &Term, env: &Substitution) -> bool {
    match resolve(term, env) {
        Term::Var(other) => name == other,
        _ => false,
    }
}

fn unify(left: &Term, right: &Term, env: &mut Substitution) -> bool {
    let left = resolve(left, env);
    let right = resolve(right, env);
    match (&left, &right) {
        (Term::Var(a), Term::Var(b)) if a == b => true,
        (Term::Var(a), _) => {
            if occurs(a, &right, env) {
                return false;
            }
            env.insert(a.clone(), right);
            true
        }
        (_, Term::Var(b)) => {
            if occurs(b, &left, env) {
                return false;
            }
            env.insert(b.clone(), left);
            true
        }
        _ => left == right,
    }
}

fn unify_fact(pattern: &Fact, ground: &Fact, env: &mut Substitution) -> bool {
    pattern.predicate == ground.predicate
        && pattern.args.len() == ground.args.len()
        && pattern
            .args
            .iter()
            .zip(&ground.args)
            .all(|(a, b)| unify(a, b, env))
}

fn instantiate(fact: &Fact, env: &Substitution) -> Option<Fact> {
    let args = fact
        .args
        .iter()
        .map(|term| resolve(term, env))
        .collect::<Vec<_>>();
    if args.iter().any(|term| matches!(term, Term::Var(_))) {
        return None;
    }
    Some(Fact {
        predicate: fact.predicate.clone(),
        args,
    })
}

fn join_premises(
    body: &[Fact],
    facts: &[Fact],
    index: usize,
    env: Substitution,
    output: &mut Vec<Substitution>,
    max_bindings: usize,
) -> Result<(), EvalError> {
    if index == body.len() {
        if output.len() >= max_bindings {
            return Err(EvalError::BindingLimitExceeded(max_bindings));
        }
        output.push(env);
        return Ok(());
    }
    let pattern = &body[index];
    for candidate in facts
        .iter()
        .filter(|fact| fact.predicate == pattern.predicate)
    {
        let mut next = env.clone();
        if unify_fact(pattern, candidate, &mut next) {
            join_premises(body, facts, index + 1, next, output, max_bindings)?;
        }
    }
    Ok(())
}

/// Evaluate a finite, function-free Datalog program to a deterministic fixpoint.
/// Every body premise shares one substitution environment; recursion proceeds
/// in deterministic fixpoint rounds until no new facts are produced or a bound is hit.
pub fn evaluate(
    base_facts: impl IntoIterator<Item = Fact>,
    rules: &[Rule],
    max_rounds: usize,
    max_facts: usize,
) -> Result<BTreeSet<Fact>, EvalError> {
    evaluate_with_limits(base_facts, rules, max_rounds, max_facts, DEFAULT_MAX_FACTS)
}

/// Evaluate with an explicit cap on intermediate substitutions per rule and round.
pub fn evaluate_with_limits(
    base_facts: impl IntoIterator<Item = Fact>,
    rules: &[Rule],
    max_rounds: usize,
    max_facts: usize,
    max_bindings: usize,
) -> Result<BTreeSet<Fact>, EvalError> {
    let mut facts = base_facts.into_iter().collect::<BTreeSet<_>>();
    if facts.len() > max_facts {
        return Err(EvalError::FactLimitExceeded(max_facts));
    }
    for fact in &facts {
        if fact.predicate.is_empty() {
            return Err(EvalError::EmptyPredicate);
        }
    }
    for rule in rules {
        if rule.head.predicate.is_empty() || rule.body.iter().any(|p| p.predicate.is_empty()) {
            return Err(EvalError::EmptyPredicate);
        }
        let body_vars = rule
            .body
            .iter()
            .flat_map(|p| p.args.iter())
            .filter_map(|t| {
                if let Term::Var(name) = t {
                    Some(name.clone())
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>();
        for term in &rule.head.args {
            if let Term::Var(name) = term {
                if !body_vars.contains(name) {
                    return Err(EvalError::UnsafeHeadVariable(name.clone()));
                }
            }
        }
    }

    for round in 0..max_rounds {
        let snapshot = facts.iter().cloned().collect::<Vec<_>>();
        let mut delta = BTreeSet::new();
        for rule in rules {
            if rule.body.is_empty() {
                continue;
            }
            let mut bindings = Vec::new();
            join_premises(
                &rule.body,
                &snapshot,
                0,
                Substitution::new(),
                &mut bindings,
                max_bindings,
            )?;
            for env in bindings {
                if let Some(derived) = instantiate(&rule.head, &env) {
                    if !facts.contains(&derived) {
                        delta.insert(derived);
                    }
                }
            }
        }
        if delta.is_empty() {
            return Ok(facts);
        }
        if facts.len().saturating_add(delta.len()) > max_facts {
            return Err(EvalError::FactLimitExceeded(max_facts));
        }
        facts.extend(delta);
        if round + 1 == max_rounds {
            return Err(EvalError::RoundLimitExceeded(max_rounds));
        }
    }
    Err(EvalError::RoundLimitExceeded(max_rounds))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(value: &str) -> Term {
        Term::Atom(value.to_owned())
    }
    fn var(value: &str) -> Term {
        Term::Var(value.to_owned())
    }
    fn fact(predicate: &str, args: Vec<Term>) -> Fact {
        Fact {
            predicate: predicate.to_owned(),
            args,
        }
    }

    #[test]
    fn shared_variables_unify_across_three_premises() {
        let base = [
            fact("edge", vec![atom("a"), atom("b")]),
            fact("edge", vec![atom("b"), atom("c")]),
            fact("allowed", vec![atom("c")]),
        ];
        let rule = Rule {
            id: "three-hop-join".into(),
            head: fact("accepted", vec![var("origin"), var("destination")]),
            body: vec![
                fact("edge", vec![var("origin"), var("middle")]),
                fact("edge", vec![var("middle"), var("destination")]),
                fact("allowed", vec![var("destination")]),
            ],
        };
        let result = evaluate(base, &[rule], 8, 100).unwrap();
        assert!(result.contains(&fact("accepted", vec![atom("a"), atom("c")])));
    }

    #[test]
    fn recursive_transitive_closure_reaches_fixpoint() {
        let base = [
            fact("edge", vec![atom("a"), atom("b")]),
            fact("edge", vec![atom("b"), atom("c")]),
            fact("edge", vec![atom("c"), atom("d")]),
        ];
        let rules = [
            Rule {
                id: "path-base".into(),
                head: fact("path", vec![var("x"), var("y")]),
                body: vec![fact("edge", vec![var("x"), var("y")])],
            },
            Rule {
                id: "path-recursive".into(),
                head: fact("path", vec![var("x"), var("z")]),
                body: vec![
                    fact("path", vec![var("x"), var("y")]),
                    fact("edge", vec![var("y"), var("z")]),
                ],
            },
        ];
        let result = evaluate(base, &rules, 16, 1_000).unwrap();
        assert!(result.contains(&fact("path", vec![atom("a"), atom("d")])));
    }

    #[test]
    fn conflicting_shared_binding_does_not_derive() {
        let base = [
            fact("left", vec![atom("a")]),
            fact("right", vec![atom("b")]),
        ];
        let rule = Rule {
            id: "same-value".into(),
            head: fact("joined", vec![var("x")]),
            body: vec![fact("left", vec![var("x")]), fact("right", vec![var("x")])],
        };
        let result = evaluate(base, &[rule], 8, 100).unwrap();
        assert!(!result.iter().any(|f| f.predicate == "joined"));
    }

    #[test]
    fn intermediate_join_explosion_hits_binding_limit() {
        let base = [
            fact("left", vec![atom("a")]),
            fact("left", vec![atom("b")]),
            fact("right", vec![atom("x")]),
            fact("right", vec![atom("y")]),
        ];
        let rule = Rule {
            id: "bounded-cross-product".into(),
            head: fact("pair", vec![var("x"), var("y")]),
            body: vec![
                fact("left", vec![var("x")]),
                fact("right", vec![var("y")]),
            ],
        };
        assert_eq!(
            evaluate_with_limits(base, &[rule], 8, 100, 2),
            Err(EvalError::BindingLimitExceeded(2))
        );
    }

    #[test]
    fn unsafe_head_variables_are_rejected() {
        let rule = Rule {
            id: "unsafe".into(),
            head: fact("derived", vec![var("not_in_body")]),
            body: vec![fact("source", vec![var("x")])],
        };
        assert_eq!(
            evaluate([], &[rule], 8, 100),
            Err(EvalError::UnsafeHeadVariable("not_in_body".into()))
        );
    }
}
