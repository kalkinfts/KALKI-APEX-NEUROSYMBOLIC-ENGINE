use kalki_pce_kernel::{
    state_root, BoundObligation, ExecutionInvariant, KernelError, UnverifiedCapsule,
};
use kalki_pchs::{BoolExpr, IntExpr, SolverOutcome};
use std::time::Duration;

const DOMAIN: [u8; 16] = *b"KALKI-APEX-PCEK!";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let invariant = ExecutionInvariant {
        allowed_domain: DOMAIN,
        max_code_bytes: 1024,
        max_memory_cells: 0,
        max_steps: 2,
        max_stack_depth: 4,
    };
    let code = vec![0xff]; // halt-only, no state mutation
    let code_digest = *blake3::hash(&code).as_bytes();
    let safe = IntExpr::Var("safe".to_owned());
    let assumption = BoolExpr::Ge(safe.clone(), IntExpr::Const(0));
    let obligation = BoundObligation::new(
        code_digest,
        vec!["safe".to_owned()],
        vec![assumption.clone()],
        BoolExpr::Ge(safe.clone(), IntExpr::Const(0)),
    )?;

    let capsule = UnverifiedCapsule::new(1, DOMAIN, state_root(&[]), code.clone(), 1, 0);
    let result = capsule
        .validate(&invariant, &[])?
        .prove_obligation("z3", Duration::from_secs(10), &obligation)?
        .execute()?;
    assert_eq!(result.memory, Vec::<i64>::new());
    assert_eq!(result.instructions_executed, 1);
    assert_eq!(result.code_digest, code_digest);

    // A weaker postcondition has a counterexample (safe = 0), so admission
    // must fail closed even though the solver itself ran successfully.
    let counterexample = BoundObligation::new(
        code_digest,
        vec!["safe".to_owned()],
        vec![assumption],
        BoolExpr::Ge(safe, IntExpr::Const(1)),
    )?;
    let capsule = UnverifiedCapsule::new(2, DOMAIN, state_root(&[]), code, 1, 0);
    let rejected = capsule
        .validate(&invariant, &[])?
        .prove_obligation("z3", Duration::from_secs(10), &counterexample);
    assert!(matches!(rejected, Err(KernelError::SolverRejected(SolverOutcome::Sat))));

    println!("PCEK Z3 admission: UNSAT accepted; SAT denied; state root verified.");
    Ok(())
}
