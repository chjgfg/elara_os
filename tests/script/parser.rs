use elara_os::script::parser::*;
use std::{assert, assert_eq, format};

#[test]
fn control_flow_and_functions() {
    assert_eq!(
        parse(
            "f() { echo \"$1\"; }; for x in a b; do if true; then f \"$x\"; else false; fi; done\n"
        )
        .unwrap()
        .len(),
        2
    );
    assert!(parse("while false; do echo x; done\r\n").is_ok());
    assert!(parse("echo if; echo 'then'\n").is_ok());
}
#[test]
fn invalid_script_is_rejected_as_a_whole() {
    for source in [
        "echo ok; if true; echo bad",
        "echo ${x",
        "echo ${x@unknown}",
        "cat |",
        "echo x &&",
        "echo prefix\"$@\"",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}
#[test]
fn nested_syntax_has_a_hard_limit() {
    let source = format!("{}true;{}", "if true; then ".repeat(40), "fi;".repeat(40));
    assert!(parse(&source).is_err());
}
#[test]
fn malformed_for_and_function_definitions_fail() {
    for source in [
        "for 1x in a; do true; done",
        "for x in a do true; done",
        "for x; do true",
        "f() echo x",
        "f() { true;",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}

#[test]
fn implemented_redirection_stderr_pipeline_and_subshell_syntax_has_structured_ast() {
    let ast = parse("(echo x) 2>f >a >b |& cat").unwrap();
    let Node::Chain { first, .. } = &ast[0] else {
        std::panic!("chain")
    };
    assert_eq!(first.commands.len(), 2);
    let command = &first.commands[0];
    assert!(command.group.is_some());
    assert!(command.pipe_stderr);
    assert_eq!(
        command.redirects.iter().map(|r| r.fd).collect::<Vec<_>>(),
        std::vec![2, 1, 1]
    );
}
