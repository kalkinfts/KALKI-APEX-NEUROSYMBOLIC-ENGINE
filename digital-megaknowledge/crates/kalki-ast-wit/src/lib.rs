use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnowledgeNode {
    pub title: String,
    pub language: String,
    pub source_code: String,
    pub source_start_byte: usize,
    pub source_end_byte: usize,
}

pub fn parse_markdown_to_nodes(markdown: &str) -> Result<Vec<KnowledgeNode>> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_md::LANGUAGE.into())
        .context("loading tree-sitter Markdown grammar")?;
    let tree = parser.parse(markdown, None).context("parsing Markdown")?;
    if tree.root_node().has_error() {
        anyhow::bail!("Markdown syntax tree contains parse errors");
    }
    let mut out = Vec::new();
    let mut title = "root-module".to_owned();
    walk(tree.root_node(), markdown.as_bytes(), &mut title, &mut out);
    Ok(out)
}

fn walk(node: Node<'_>, source: &[u8], title: &mut String, out: &mut Vec<KnowledgeNode>) {
    if node.kind() == "atx_heading" {
        if let Ok(raw) = node.utf8_text(source) {
            let value = raw.trim_start_matches('#').trim();
            if !value.is_empty() {
                *title = slug(value);
            }
        }
    }
    if node.kind() == "fenced_code_block" {
        let mut language = "text".to_owned();
        let mut code = String::new();
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "info_string" => {
                    language = child.utf8_text(source).unwrap_or("text")
                        .split_whitespace().next().unwrap_or("text").to_ascii_lowercase();
                }
                "code_fence_content" => {
                    code = child.utf8_text(source).unwrap_or("").to_owned();
                }
                _ => {}
            }
        }
        out.push(KnowledgeNode {
            title: title.clone(),
            language,
            source_code: code,
            source_start_byte: node.start_byte(),
            source_end_byte: node.end_byte(),
        });
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, source, title, out);
    }
}

fn slug(value: &str) -> String {
    let mut result = String::new();
    let mut dash = false;
    for ch in value.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            result.push(ch);
            dash = false;
        } else if !result.is_empty() && !dash {
            result.push('-');
            dash = true;
        }
    }
    while result.ends_with('-') { result.pop(); }
    if result.is_empty() { "knowledge-unit".to_owned() } else { result }
}

pub fn synthesize_wit(node: &KnowledgeNode) -> String {
    let name = slug(&node.title);
    format!(
        "package kalki:{name}@0.1.0;\n\ninterface knowledge {{\n  execute: func(input: string) -> result<string, string>;\n}}\n\nworld knowledge-unit {{\n  export knowledge;\n}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_fenced_code_with_heading_context() {
        let md = "# Build HTTP Client\n\n\u0060\u0060\u0060rust\nfn main() {}\n\u0060\u0060\u0060\n";
        let nodes = parse_markdown_to_nodes(md).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].title, "build-http-client");
        assert_eq!(nodes[0].language, "rust");
        assert!(nodes[0].source_code.contains("fn main"));
    }

    #[test]
    fn emits_deterministic_wit_without_ambient_network_imports() {
        let node = KnowledgeNode { title: "A lesson".into(), language: "text".into(),
            source_code: String::new(), source_start_byte: 0, source_end_byte: 0 };
        let wit = synthesize_wit(&node);
        assert_eq!(wit, synthesize_wit(&node));
        assert!(!wit.contains("http"));
        assert!(wit.contains("export knowledge;"));
    }
}
