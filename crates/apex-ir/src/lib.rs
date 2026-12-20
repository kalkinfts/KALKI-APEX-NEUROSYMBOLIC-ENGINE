//! Bootstrap typed IR for KALKI APEX.
//!
//! This crate intentionally models syntax and control-flow structure only.
//! It does not claim Python semantic equivalence or verification soundness.

#![forbid(unsafe_code)]

/// Stable source location for diagnostics and later proof traceability.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceSpan {
    pub file: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

/// A deliberately small expression language. Unsupported Python constructs
/// must remain unsupported rather than being silently approximated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Name(String),
    Integer(i128),
    Boolean(bool),
    UnaryNot(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Equal(Box<Expr>, Box<Expr>),
    LessThan(Box<Expr>, Box<Expr>),
}

/// Explicit control-flow nodes. Loop invariants and path conditions are not
/// inferred here; later passes must establish them before verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Assign { target: String, value: Expr, span: SourceSpan },
    Assert { condition: Expr, span: SourceSpan },
    If {
        condition: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: SourceSpan,
    },
    While {
        condition: Expr,
        body: Vec<Stmt>,
        span: SourceSpan,
    },
    Return { value: Option<Expr>, span: SourceSpan },
    Unsupported { kind: String, span: SourceSpan },
}

/// A parsed function body with its source identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub parameters: Vec<String>,
    pub body: Vec<Stmt>,
    pub span: SourceSpan,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span() -> SourceSpan {
        SourceSpan {
            file: "fixture.py".into(),
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            start_column: 0,
            end_line: 1,
            end_column: 1,
        }
    }

    #[test]
    fn unsupported_syntax_is_representable() {
        let stmt = Stmt::Unsupported { kind: "try".into(), span: span() };
        assert!(matches!(stmt, Stmt::Unsupported { .. }));
    }
}
