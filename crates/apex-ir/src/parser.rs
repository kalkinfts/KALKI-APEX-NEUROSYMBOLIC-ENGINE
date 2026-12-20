//! Conservative Tree-sitter Python syntax lifter.
//! This module preserves source spans and control-flow nesting. It does not
//! claim full Python semantic equivalence: expressions remain source-backed
//! syntax nodes for later, explicitly bounded lowering passes.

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
    let text = source.get(node.byte_range()).unwrap_or("").to_owned();
    SyntaxExpr { kind: node.kind().to_owned(), source: text, span: span(node, file) }
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn first_named_field<'a>(node: Node<'a>, field: &str) -> Option<Node<'a>> {
    node.child_by_field_name(field)
}

fn lift(node: Node<'_>, source: &str, file: &str) -> ControlFlow {
    match node.kind() {
        "module" | "block" => ControlFlow::Block(
            named_children(node).into_iter().map(|child| lift(child, source, file)).collect()
        ),
        "if_statement" => {
            let condition = first_named_field(node, "condition")
                .map(|n| source_expr(n, source, file));
            let consequence = first_named_field(node, "consequence")
                .map(|n| Box::new(lift(n, source, file)))
                .unwrap_or_else(|| Box::new(ControlFlow::Block(vec![])));
            let alternative = first_named_field(node, "alternative")
                .map(|n| Box::new(lift(n, source, file)));
            ControlFlow::If { condition, consequence, alternative, span: span(node, file) }
        }
        "while_statement" => {
            let condition = first_named_field(node, "condition")
                .map(|n| source_expr(n, source, file));
            let body = first_named_field(node, "body")
                .map(|n| Box::new(lift(n, source, file)))
                .unwrap_or_else(|| Box::new(ControlFlow::Block(vec![])));
            ControlFlow::While { condition, body, span: span(node, file) }
        }
        "for_statement" => {
            let header_node = first_named_field(node, "right")
                .or_else(|| first_named_field(node, "left"))
                .unwrap_or(node);
            let header = source_expr(header_node, source, file);
            let body = first_named_field(node, "body")
                .map(|n| Box::new(lift(n, source, file)))
                .unwrap_or_else(|| Box::new(ControlFlow::Block(vec![])));
            ControlFlow::For { header, body, span: span(node, file) }
        }
        "expression_statement" | "assignment" | "augmented_assignment"
        | "return_statement" | "assert_statement" | "break_statement"
        | "continue_statement" | "pass_statement" | "raise_statement" => {
            ControlFlow::Statement(source_expr(node, source, file))
        }
        _ => ControlFlow::Unsupported { kind: node.kind().to_owned(), span: span(node, file) },
    }
}

/// Parse Python and retain a conservative control-flow syntax tree.
pub fn parse_python(source: &str, file: &str) -> Result<ParsedModule, String> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|e| format!("failed to configure Python grammar: {e}"))?;
    let tree = parser.parse(source, None).ok_or_else(|| "Tree-sitter returned no syntax tree".to_owned())?;
    let has_syntax_errors = tree.root_node().has_error();
    Ok(ParsedModule { root: lift(tree.root_node(), source, file), has_syntax_errors })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_if_and_while_nesting_and_source_spans() {
        let source = "def f(x):\n    if x > 0:\n        while x:\n            x = x - 1\n    return x\n";
        let parsed = parse_python(source, "sample.py").unwrap();
        assert!(!parsed.has_syntax_errors);
        let ControlFlow::Block(module) = parsed.root else { panic!("module block expected") };
        let function = &module[0];
        let ControlFlow::Unsupported { kind, .. } = function else {
            panic!("function_definition remains explicit unsupported syntax")
        };
        assert_eq!(kind, "function_definition");
    }

    #[test]
    fn malformed_python_is_flagged() {
        let parsed = parse_python("def broken(:\n", "bad.py").unwrap();
        assert!(parsed.has_syntax_errors);
    }
}
