//! Conservative Tree-sitter Python syntax lifter.
//! Syntax preservation is not semantic verification.

use crate::SourceSpan;
use tree_sitter::{Node, Parser};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntaxExpr {
    pub kind: String,
    pub source: String,
    pub span: SourceSpan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFlow {
    Block(Vec<ControlFlow>),
    If {
        condition: Option<SyntaxExpr>,
        consequence: Box<ControlFlow>,
        alternative: Option<Box<ControlFlow>>,
        span: SourceSpan,
    },
    While {
        condition: Option<SyntaxExpr>,
        body: Box<ControlFlow>,
        span: SourceSpan,
    },
    For {
        header: SyntaxExpr,
        body: Box<ControlFlow>,
        span: SourceSpan,
    },
    Statement(SyntaxExpr),
    Unsupported {
        kind: String,
        span: SourceSpan,
        children: Vec<ControlFlow>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedModule {
    pub root: ControlFlow,
    pub has_syntax_errors: bool,
}

fn span(node: Node<'_>, file: &str) -> SourceSpan {
    let start = node.start_position();
    let end = node.end_position();
    SourceSpan {
        file: file.to_owned(),
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: (start.row + 1) as u32,
        start_column: start.column as u32,
        end_line: (end.row + 1) as u32,
        end_column: end.column as u32,
    }
}

fn source_expr(node: Node<'_>, source: &str, file: &str) -> SyntaxExpr {
    SyntaxExpr {
        kind: node.kind().to_owned(),
        source: source.get(node.byte_range()).unwrap_or("").to_owned(),
        span: span(node, file),
    }
}

fn named_children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn field<'tree>(node: Node<'tree>, name: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name)
}

fn lift(node: Node<'_>, source: &str, file: &str) -> ControlFlow {
    match node.kind() {
        "module" | "block" => ControlFlow::Block(
            named_children(node)
                .into_iter()
                .map(|child| lift(child, source, file))
                .collect(),
        ),
        "if_statement" => ControlFlow::If {
            condition: field(node, "condition").map(|child| source_expr(child, source, file)),
            consequence: Box::new(
                field(node, "consequence")
                    .map(|child| lift(child, source, file))
                    .unwrap_or(ControlFlow::Block(vec![])),
            ),
            alternative: field(node, "alternative")
                .map(|child| Box::new(lift(child, source, file))),
            span: span(node, file),
        },
        "while_statement" => ControlFlow::While {
            condition: field(node, "condition").map(|child| source_expr(child, source, file)),
            body: Box::new(
                field(node, "body")
                    .map(|child| lift(child, source, file))
                    .unwrap_or(ControlFlow::Block(vec![])),
            ),
            span: span(node, file),
        },
        "for_statement" => ControlFlow::For {
            header: source_expr(
                field(node, "right")
                    .or_else(|| field(node, "left"))
                    .unwrap_or(node),
                source,
                file,
            ),
            body: Box::new(
                field(node, "body")
                    .map(|child| lift(child, source, file))
                    .unwrap_or(ControlFlow::Block(vec![])),
            ),
            span: span(node, file),
        },
        "expression_statement"
        | "assignment"
        | "augmented_assignment"
        | "return_statement"
        | "assert_statement"
        | "break_statement"
        | "continue_statement"
        | "pass_statement"
        | "raise_statement" => ControlFlow::Statement(source_expr(node, source, file)),
        kind => ControlFlow::Unsupported {
            kind: kind.to_owned(),
            span: span(node, file),
            children: named_children(node)
                .into_iter()
                .map(|child| lift(child, source, file))
                .collect(),
        },
    }
}

/// Parse Python and retain a conservative control-flow syntax tree.
pub fn parse_python(source: &str, file: &str) -> Result<ParsedModule, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|error| format!("Python grammar setup failed: {error}"))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| "Tree-sitter returned no syntax tree".to_owned())?;
    let has_syntax_errors = tree.root_node().has_error();
    Ok(ParsedModule {
        root: lift(tree.root_node(), source, file),
        has_syntax_errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_kinds(node: &ControlFlow, kinds: &[&str]) -> bool {
        match node {
            ControlFlow::If {
                consequence,
                alternative,
                ..
            } => {
                (kinds.contains(&"if") || contains_kinds(consequence, kinds))
                    || alternative
                        .as_deref()
                        .is_some_and(|child| contains_kinds(child, kinds))
            }
            ControlFlow::While { body, .. } => {
                kinds.contains(&"while") || contains_kinds(body, kinds)
            }
            ControlFlow::For { body, .. } => {
                kinds.contains(&"for") || contains_kinds(body, kinds)
            }
            ControlFlow::Block(items) => items.iter().any(|child| contains_kinds(child, kinds)),
            ControlFlow::Unsupported { children, .. } => {
                children.iter().any(|child| contains_kinds(child, kinds))
            }
            ControlFlow::Statement(_) => false,
        }
    }

    #[test]
    fn malformed_python_is_flagged() {
        assert!(
            parse_python("def broken(:\n", "bad.py")
                .unwrap()
                .has_syntax_errors
        );
    }

    #[test]
    fn discovers_branches_and_loops_inside_function_bodies() {
        let source =
            "def f(xs):\n    if xs:\n        while xs:\n            for x in xs:\n                pass\n";
        let parsed = parse_python(source, "nested.py").unwrap();
        assert!(!parsed.has_syntax_errors);
        assert!(contains_kinds(&parsed.root, &["if"]));
        assert!(contains_kinds(&parsed.root, &["while"]));
        assert!(contains_kinds(&parsed.root, &["for"]));
    }

    #[test]
    fn source_offsets_are_preserved() {
        let source = "x = 1\n";
        let parsed = parse_python(source, "fixture.py").unwrap();
        let ControlFlow::Block(items) = parsed.root else {
            panic!("module block")
        };
        let ControlFlow::Statement(expression) = &items[0] else {
            panic!("assignment statement")
        };
        assert_eq!(expression.span.start_line, 1);
        assert_eq!(expression.source, "x = 1");
    }
}
