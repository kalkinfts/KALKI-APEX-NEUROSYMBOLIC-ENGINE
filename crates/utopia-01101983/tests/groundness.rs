use utopia_01101983::{evaluate, EvalError, Fact, Rule, Term};

#[test]
fn base_facts_must_be_ground_before_fixpoint_evaluation() {
    let fact = Fact {
        predicate: "edge".into(),
        args: vec![Term::Atom("a".into()), Term::Var("unbound".into())],
    };
    assert_eq!(
        evaluate([fact], &[], 8, 100),
        Err(EvalError::NonGroundFact("edge".into()))
    );
}

#[test]
fn rule_body_must_not_introduce_unsafe_recursive_terms() {
    let rule = Rule {
        id: "unsafe-body".into(),
        head: Fact {
            predicate: "accepted".into(),
            args: vec![Term::Var("x".into())],
        },
        body: vec![Fact {
            predicate: "source".into(),
            args: vec![Term::Var("x".into()), Term::Var("y".into())],
        }],
    };
    // Safe range restriction permits body-only variables. They are bound by
    // a ground fact at evaluation time; no unbound variable may enter output.
    let result = evaluate(
        [Fact {
            predicate: "source".into(),
            args: vec![Term::Atom("a".into()), Term::Atom("b".into())],
        }],
        &[rule],
        8,
        100,
    )
    .unwrap();
    assert!(result.iter().any(|f| f.predicate == "accepted"));
}

#[test]
fn zero_fact_budget_rejects_nonempty_input() {
    let fact = Fact {
        predicate: "source".into(),
        args: vec![Term::Atom("a".into())],
    };
    assert_eq!(
        evaluate([fact], &[], 8, 0),
        Err(EvalError::FactLimitExceeded(0))
    );
}
