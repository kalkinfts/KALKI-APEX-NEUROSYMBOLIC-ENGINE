//! Equality saturation for a deliberately small pure arithmetic language.
//!
//! This crate is not connected to Python execution semantics. Rewrites are
//! valid only for the mathematical expression language defined below.

use egg::{
    define_language, rewrite, Extractor, RecExpr, Rewrite, Runner, Symbol, EGraph, AstSize,
};

define_language! {
    pub enum Math {
        Num(i64),
        Symbol(Symbol),
        "+" = Add([egg::Id; 2]),
        "*" = Mul([egg::Id; 2]),
        "-" = Sub([egg::Id; 2]),
    }
}

fn rules() -> Vec<Rewrite<Math, ()>> {
    vec![
        rewrite!("add-zero"; "(+ ?x 0)" => "?x"),
        rewrite!("add-zero-commuted"; "(+ 0 ?x)" => "?x"),
        rewrite!("mul-one"; "(* ?x 1)" => "?x"),
        rewrite!("mul-one-commuted"; "(* 1 ?x)" => "?x"),
        rewrite!("mul-zero"; "(* ?x 0)" => "0"),
        rewrite!("mul-zero-commuted"; "(* 0 ?x)" => "0"),
        rewrite!("sub-zero"; "(- ?x 0)" => "?x"),
        rewrite!("sub-self"; "(- ?x ?x)" => "0"),
    ]
}

/// Simplify a pure arithmetic S-expression and return the cheapest equivalent
/// expression found within bounded equality-saturation resources.
pub fn simplify(expression: &str) -> Result<String, String> {
    let expression: RecExpr<Math> = expression
        .parse()
        .map_err(|error| format!("invalid arithmetic expression: {error}"))?;
    let runner = Runner::<Math, (), ()>::default()
        .with_expr(&expression)
        .with_iter_limit(8)
        .with_node_limit(10_000)
        .run(&rules());
    let root = runner.roots[0];
    let extractor = Extractor::new(&runner.egraph, AstSize);
    let (_, best) = extractor.find_best(root);
    Ok(best.to_string())
}

#[cfg(test)]
mod tests {
    use super::simplify;

    #[test]
    fn removes_additive_identity() {
        assert_eq!(simplify("(+ x 0)").unwrap(), "x");
    }

    #[test]
    fn removes_multiplicative_identity() {
        assert_eq!(simplify("(* 1 value)").unwrap(), "value");
    }

    #[test]
    fn reduces_self_subtraction() {
        assert_eq!(simplify("(- counter counter)").unwrap(), "0");
    }

    #[test]
    fn rejects_invalid_expression() {
        assert!(simplify("(+ x)").is_err());
    }
}
