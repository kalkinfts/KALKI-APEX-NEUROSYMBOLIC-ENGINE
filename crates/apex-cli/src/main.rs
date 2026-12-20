use std::{env, fs, process};

use apex_ir::parser::parse_python;

fn main() {
    let mut args = env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: apex <python-file>");
        process::exit(64);
    };

    if args.next().is_some() {
        eprintln!("error: expected exactly one Python source path");
        process::exit(64);
    }

    let source = match fs::read_to_string(&path) {
        Ok(source) => source,
        Err(error) => {
            eprintln!("error: cannot read {path}: {error}");
            process::exit(66);
        }
    };

    match parse_python(&source, &path) {
        Ok(parsed) => {
            println!("{:#?}", parsed.root);
            if parsed.has_syntax_errors {
                eprintln!("warning: Python syntax errors were detected; output is not suitable for verification");
                process::exit(2);
            }
        }
        Err(error) => {
            eprintln!("error: {error}");
            process::exit(70);
        }
    }
}
