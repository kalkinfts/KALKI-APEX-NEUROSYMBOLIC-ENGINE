use utopia_01101983::{evaluate, EvalError, Fact, Rule, Term};

#[test]
fn rule_body_only_variables_are_bound_by_ground_candidates() {
    let rule = Rule {
        id: "body-only-variable".into(),
        head: Fact {
            predicate: "accepted".into(),
            args: vec![Term::Var("x".into())],
        },
        body: vec![Fact {
            predicate: "source".into(),
            args: vec![Term::Var("x".into()), Term::Var("y".into())],
        }],
    };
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
    assert!(result.contains(&Fact {
        predicate: "accepted".into(),
        args: vec![Term::Atom("a".into())],
    }));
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
