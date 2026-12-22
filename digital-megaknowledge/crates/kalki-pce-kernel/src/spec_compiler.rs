//! Bounded JSON-to-SMT compiler for model-proposed integer invariants.
//!
//! Input is a typed AST, never free-form natural language. The compiler rejects
//! unknown operators, undeclared variables, excessive size/depth and malformed
//! expressions. The resulting obligation is still only a mathematical claim;
//! the PCEK decoder/interpreter separately enforces its documented bytecode
//! semantics. A model-generated spec is untrusted until reviewed and tested.

use crate::{BoundObligation, KernelError};
use kalki_pchs::{BoolExpr, IntExpr};
use serde::Deserialize;

pub const MAX_SPEC_BYTES: usize = 16 * 1024;
pub const MAX_VARIABLES: usize = 64;
pub const MAX_ASSUMPTIONS: usize = 128;
pub const MAX_AST_NODES: usize = 1024;
pub const MAX_AST_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecCompileError {
    InputTooLarge,
    TooManyVariables,
    TooManyAssumptions,
    TooManyNodes,
    ExpressionTooDeep,
    InvalidJson(String),
    InvalidObligation(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvariantSpec {
    variables: Vec<String>,
    assumptions: Vec<BoolSpec>,
    postcondition: BoolSpec,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case", deny_unknown_fields)]
enum IntSpec {
    Var(String),
    Const(i64),
    Add([Box<IntSpec>; 2]),
    Sub([Box<IntSpec>; 2]),
    Mul([Box<IntSpec>; 2]),
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case", deny_unknown_fields)]
enum BoolSpec {
    Eq([Box<IntSpec>; 2]),
    Le([Box<IntSpec>; 2]),
    Lt([Box<IntSpec>; 2]),
    Ge([Box<IntSpec>; 2]),
    Gt([Box<IntSpec>; 2]),
    And(Vec<BoolSpec>),
    Not(Box<BoolSpec>),
}

/// Compile a typed JSON invariant and bind it to the exact PCEK bytecode digest.
///
/// Example shape:
/// {
///   "variables": ["balance", "amount"],
///   "assumptions": [{"kind":"ge","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]}],
///   "postcondition": {"kind":"ge","value":[{"kind":"sub","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]},{"kind":"const","value":0}]}
/// }
pub fn compile_invariant_spec_json(
    input: &[u8],
    code_digest: [u8; 32],
) -> Result<BoundObligation, SpecCompileError> {
    if input.len() > MAX_SPEC_BYTES {
        return Err(SpecCompileError::InputTooLarge);
    }
    let spec: InvariantSpec = serde_json::from_slice(input)
        .map_err(|error| SpecCompileError::InvalidJson(error.to_string()))?;
    if spec.variables.len() > MAX_VARIABLES {
        return Err(SpecCompileError::TooManyVariables);
    }
    if spec.assumptions.is_empty() || spec.assumptions.len() > MAX_ASSUMPTIONS {
        return Err(SpecCompileError::TooManyAssumptions);
    }

    let mut budget = 0;
    let mut assumptions = Vec::with_capacity(spec.assumptions.len());
    for expression in &spec.assumptions {
        assumptions.push(compile_bool(expression, 0, &mut budget)?);
    }
    let postcondition = compile_bool(&spec.postcondition, 0, &mut budget)?;
    let bound = BoundObligation::new(
        code_digest,
        spec.variables,
        assumptions,
        postcondition,
    ).map_err(map_kernel_error)?;
    bound.to_smt2().map_err(map_kernel_error)?;
    Ok(bound)
}

fn consume_node(depth: usize, budget: &mut usize) -> Result<(), SpecCompileError> {
    if depth > MAX_AST_DEPTH {
        return Err(SpecCompileError::ExpressionTooDeep);
    }
    *budget += 1;
    if *budget > MAX_AST_NODES {
        return Err(SpecCompileError::TooManyNodes);
    }
    Ok(())
}

fn compile_int(
    expression: &IntSpec,
    depth: usize,
    budget: &mut usize,
) -> Result<IntExpr, SpecCompileError> {
    consume_node(depth, budget)?;
    match expression {
        IntSpec::Var(name) => Ok(IntExpr::Var(name.clone())),
        IntSpec::Const(value) => Ok(IntExpr::Const(*value)),
        IntSpec::Add(args) => Ok(IntExpr::Add(
            Box::new(compile_int(&args[0], depth + 1, budget)?),
            Box::new(compile_int(&args[1], depth + 1, budget)?),
        )),
        IntSpec::Sub(args) => Ok(IntExpr::Sub(
            Box::new(compile_int(&args[0], depth + 1, budget)?),
            Box::new(compile_int(&args[1], depth + 1, budget)?),
        )),
        IntSpec::Mul(args) => Ok(IntExpr::Mul(
            Box::new(compile_int(&args[0], depth + 1, budget)?),
            Box::new(compile_int(&args[1], depth + 1, budget)?),
        )),
    }
}

fn compile_bool(
    expression: &BoolSpec,
    depth: usize,
    budget: &mut usize,
) -> Result<BoolExpr, SpecCompileError> {
    consume_node(depth, budget)?;
    match expression {
        BoolSpec::Eq(args) => Ok(BoolExpr::Eq(
            compile_int(&args[0], depth + 1, budget)?,
            compile_int(&args[1], depth + 1, budget)?,
        )),
        BoolSpec::Le(args) => Ok(BoolExpr::Le(
            compile_int(&args[0], depth + 1, budget)?,
            compile_int(&args[1], depth + 1, budget)?,
        )),
        BoolSpec::Lt(args) => Ok(BoolExpr::Lt(
            compile_int(&args[0], depth + 1, budget)?,
            compile_int(&args[1], depth + 1, budget)?,
        )),
        BoolSpec::Ge(args) => Ok(BoolExpr::Ge(
            compile_int(&args[0], depth + 1, budget)?,
            compile_int(&args[1], depth + 1, budget)?,
        )),
        BoolSpec::Gt(args) => Ok(BoolExpr::Gt(
            compile_int(&args[0], depth + 1, budget)?,
            compile_int(&args[1], depth + 1, budget)?,
        )),
        BoolSpec::And(items) => {
            if items.is_empty() {
                return Err(SpecCompileError::InvalidJson("empty conjunction".into()));
            }
            let mut compiled = Vec::with_capacity(items.len());
            for item in items {
                compiled.push(compile_bool(item, depth + 1, budget)?);
            }
            Ok(BoolExpr::And(compiled))
        }
        BoolSpec::Not(inner) => Ok(BoolExpr::Not(Box::new(
            compile_bool(inner, depth + 1, budget)?,
        ))),
    }
}

fn map_kernel_error(error: KernelError) -> SpecCompileError {
    SpecCompileError::InvalidObligation(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &[u8] = br#"{
      "variables": ["balance", "amount"],
      "assumptions": [
        {"kind":"ge","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]},
        {"kind":"gt","value":[{"kind":"var","value":"amount"},{"kind":"const","value":0}]}
      ],
      "postcondition": {
        "kind":"ge",
        "value":[
          {"kind":"sub","value":[{"kind":"var","value":"balance"},{"kind":"var","value":"amount"}]},
          {"kind":"const","value":0}
        ]
      }
    }"#;

    #[test]
    fn compiles_typed_invariant_and_binds_exact_code_digest() {
        let bound = compile_invariant_spec_json(VALID, [0x5a; 32]).unwrap();
        let smt = bound.to_smt2().unwrap();
        assert!(smt.contains("pcek_code_digest_0"));
        assert!(smt.contains("pcek_code_digest_3"));
        assert!(smt.contains("(assert (not (>= (- balance amount) 0)))"));
    }

    #[test]
    fn rejects_undeclared_variables() {
        let input = br#"{
          "variables": ["balance"],
          "assumptions": [{"kind":"ge","value":[{"kind":"var","value":"missing"},{"kind":"const","value":0}]}],
          "postcondition": {"kind":"ge","value":[{"kind":"var","value":"balance"},{"kind":"const","value":0}]}
        }"#;
        assert!(matches!(
            compile_invariant_spec_json(input, [1; 32]),
            Err(SpecCompileError::InvalidObligation(_))
        ));
    }

    #[test]
    fn rejects_unknown_operator_and_unknown_fields() {
        let input = br#"{
          "variables": ["x"],
          "assumptions": [{"kind":"execute_shell","value":"rm -rf /"}],
          "postcondition": {"kind":"ge","value":[{"kind":"var","value":"x"},{"kind":"const","value":0}]}
        }"#;
        assert!(matches!(
            compile_invariant_spec_json(input, [1; 32]),
            Err(SpecCompileError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_empty_assumptions_and_excessive_input() {
        let input = br#"{
          "variables": ["x"],
          "assumptions": [],
          "postcondition": {"kind":"ge","value":[{"kind":"var","value":"x"},{"kind":"const","value":0}]}
        }"#;
        assert!(matches!(
            compile_invariant_spec_json(input, [1; 32]),
            Err(SpecCompileError::TooManyAssumptions)
        ));
        assert!(matches!(
            compile_invariant_spec_json(&vec![b' '; MAX_SPEC_BYTES + 1], [1; 32]),
            Err(SpecCompileError::InputTooLarge)
        ));
    }

    #[test]
    fn rejects_expression_depth_over_limit() {
        let mut expression = r#"{"kind":"var","value":"x"}"#.to_string();
        for _ in 0..(MAX_AST_DEPTH + 2) {
            expression = format!(r#"{{"kind":"add","value":[{expression},{{"kind":"const","value":1}}]}}"#);
        }
        let input = format!(
            r#"{{"variables":["x"],"assumptions":[{{"kind":"ge","value":[{expression},{{"kind":"const","value":0}}]}}],"postcondition":{{"kind":"ge","value":[{{"kind":"var","value":"x"}},{{"kind":"const","value":0}}]}}}}"#
        );
        assert!(matches!(
            compile_invariant_spec_json(input.as_bytes(), [1; 32]),
            Err(SpecCompileError::ExpressionTooDeep)
        ));
    }
}
