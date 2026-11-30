//! Fast harness: actual prompt and grammar modules without filesystem setup.
#[path = "../src/script/arithmetic.rs"]
pub mod arithmetic;
#[path = "../src/script/expansion.rs"]
pub mod expansion;
#[path = "../src/script/heredoc.rs"]
pub mod heredoc;
#[path = "../src/script/interactive.rs"]
pub mod interactive;
#[path = "../src/script/lexer.rs"]
pub mod lexer;
#[path = "../src/script/parser.rs"]
pub mod parser;
#[path = "../src/script/pattern.rs"]
pub mod pattern;
#[path = "../src/script/prompt.rs"]
pub mod prompt;
use std::io::{self, Cursor};
use std::{assert, assert_eq, format, matches, panic, vec};

#[test]
fn complete_incomplete_and_invalid_inputs_are_distinct() {
    for source in [
        "",
        "echo done",
        "echo 'done'",
        "if true; then echo yes; fi",
        "f() { true; }",
        "echo $(echo yes)",
        "echo '# not a comment'",
        "echo x # ignored\\",
        "echo x |& cat",
        "echo 2>file",
    ] {
        assert!(
            matches!(prompt::probe(source), prompt::State::Complete(_)),
            "{source}"
        );
    }
    for source in [
        "echo '",
        "echo \"",
        "echo x\\",
        "echo $(echo",
        "echo ${X:-",
        "echo $((1+",
        "if",
        "if true; then",
        "if true; echo bad",
        "for x",
        "for x in a",
        "while true; do",
        "until false; do",
        "case x in",
        "case x in x) echo x ;;",
        "f()",
        "f() {",
        "echo x |",
        "true &&",
        "false ||",
        "cat <<END",
    ] {
        assert!(
            matches!(prompt::probe(source), prompt::State::Incomplete(_)),
            "{source}"
        );
    }
    for source in [
        "echo >",
        "f(",
        "echo $(echo |)",
        "echo ${X@unknown}",
        "if true; then &&",
        "fi",
        "echo 'done' )",
    ] {
        assert!(
            matches!(prompt::probe(source), prompt::State::Invalid(_)),
            "{source}"
        );
    }
}
#[test]
fn lexer_and_parser_preserve_typed_incomplete_reasons() {
    for (source, reason) in [
        ("echo '", lexer::IncompleteKind::Quote),
        (r"echo \", lexer::IncompleteKind::Escape),
        ("echo ${X", lexer::IncompleteKind::Expansion),
        ("true |", lexer::IncompleteKind::Grammar),
    ] {
        let error = parser::parse(source).unwrap_err();
        assert_eq!(error.kind, lexer::ErrorKind::Incomplete(reason));
    }
    let error = parser::parse("echo $(echo |)").unwrap_err();
    assert_eq!(
        error.kind,
        lexer::ErrorKind::Syntax,
        "closed expansion cannot be repaired outside it"
    );
}
#[test]
fn continuation_prompt_is_emitted_only_when_waiting_for_more_input() {
    let mut input = Cursor::new(b"echo 'a\r\nb'\r\necho next\r\n");
    let mut output = Vec::new();
    let prompt::Input::Ready { source, .. } = prompt::read(&mut input, &mut output, true).unwrap()
    else {
        panic!("ready");
    };
    assert_eq!(source, "echo 'a\nb'");
    assert_eq!(output, b"> ");
    output.clear();
    assert!(matches!(
        prompt::read(&mut input, &mut output, true).unwrap(),
        prompt::Input::Ready { .. }
    ));
    assert!(output.is_empty());
    let mut redirected = Cursor::new(b"echo 'a\nb'\n");
    prompt::read(&mut redirected, &mut output, false).unwrap();
    assert!(output.is_empty());
}
#[test]
fn continuation_is_bounded_by_total_bytes_and_physical_lines() {
    let source = format!("echo '\n{}'\n", "x".repeat(lexer::MAX_BYTES - 8));
    assert!(matches!(
        prompt::read(&mut Cursor::new(source), &mut Vec::new(), false).unwrap(),
        prompt::Input::Ready { .. }
    ));
    let source = format!("echo '\n{}'\necho tail\n", "x".repeat(lexer::MAX_BYTES - 7));
    assert!(matches!(
        prompt::read(&mut Cursor::new(source), &mut Vec::new(), false).unwrap(),
        prompt::Input::Rejected {
            recovery: prompt::Recovery::EndSession,
            ..
        }
    ));
    let source = format!("echo '\n{}'\n", "\n".repeat(prompt::MAX_LINES));
    assert!(matches!(
        prompt::read(&mut Cursor::new(source), &mut Vec::new(), false).unwrap(),
        prompt::Input::Rejected {
            recovery: prompt::Recovery::EndSession,
            ..
        }
    ));
}
#[test]
fn invalid_single_line_recovers_but_damaged_continuation_closes() {
    let mut input = Cursor::new(b"\xff\necho safe\n");
    assert!(matches!(
        prompt::read(&mut input, &mut Vec::new(), false).unwrap(),
        prompt::Input::Rejected {
            recovery: prompt::Recovery::NextProgram,
            ..
        }
    ));
    assert!(matches!(
        prompt::read(&mut input, &mut Vec::new(), false).unwrap(),
        prompt::Input::Ready { .. }
    ));
    let mut input = Cursor::new(b"echo '\n\xff\necho tail\n");
    assert!(matches!(
        prompt::read(&mut input, &mut Vec::new(), false).unwrap(),
        prompt::Input::Rejected {
            recovery: prompt::Recovery::EndSession,
            ..
        }
    ));
    let mut input = Cursor::new(b"echo '\n");
    let prompt::Input::Rejected { message, recovery } =
        prompt::read(&mut input, &mut Vec::new(), false).unwrap()
    else {
        panic!("EOF rejection");
    };
    assert!(message.contains("unexpected end of input"));
    assert_eq!(recovery, prompt::Recovery::NextProgram);
    assert!(matches!(
        prompt::read(&mut input, &mut Vec::new(), false).unwrap(),
        prompt::Input::End
    ));
}
#[test]
fn prompt_output_failure_does_not_consume_the_next_line() {
    struct Broken;
    impl io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("broken prompt"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut input = Cursor::new(b"echo '\nnext\n");
    assert!(prompt::read(&mut input, &mut Broken, true).is_err());
    assert_eq!(input.position(), 7);
}

#[test]
fn heredoc_bytes_are_never_lexed_as_commands_and_fd_order_is_retained() {
    let ast = parser::parse("cat <<'END' 2>&1 > /tmp/out\n' ) ; touch /tmp/no\nEND\n").unwrap();
    let parser::Node::Chain { first, .. } = &ast[0] else {
        panic!("chain")
    };
    let command = &first.commands[0];
    assert_eq!(command.redirects.len(), 3);
    assert_eq!(command.redirects[1].fd, 2);
    assert_eq!(command.redirects[1].op, lexer::Op::OutputDup);
    let body = command.redirects[0].here.as_ref().unwrap();
    assert_eq!(body.parts[0].quote, lexer::Quote::Single);
    assert_eq!(body.parts[0].text, "' ) ; touch /tmp/no\n");
    let ast = parser::parse("(echo yes; (false)) |& cat").unwrap();
    let parser::Node::Chain { first, .. } = &ast[0] else {
        panic!("chain")
    };
    assert!(first.commands[0].group.is_some());
    assert!(first.commands[0].pipe_stderr);
    for invalid in [
        "echo 99>/tmp/x",
        "cat <<\n",
        "echo 2>&x",
        "()",
        "(echo yes) extra",
    ] {
        assert!(parser::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn heredoc_inside_substitution_keeps_quote_and_parenthesis_data_out_of_the_grammar() {
    for source in [
        "echo $(cat <<EOF\n) ' data\nEOF\n)",
        "echo $(cat <<'EOF'\n$(bad) ) ' literal\nEOF\n)",
        "((echo yes))",
    ] {
        assert!(parser::parse(source).is_ok(), "{source}");
    }
    let error = parser::parse("echo $(cat <<EOF\nbody").unwrap_err();
    assert!(matches!(error.kind, lexer::ErrorKind::Incomplete(_)));
}

#[path = "../src/script/common.rs"]
pub mod common;
#[path = "../src/script/contract/mod.rs"]
pub mod contract;

#[test]
fn common_profile_is_a_shared_bounded_grammar_and_never_reinterprets_rich_syntax() {
    use contract::{parse, Error, Profile};
    assert_eq!(std::mem::size_of::<contract::Program>(), 736);
    let program = parse(
        br#"echo 'a b' "x\q" a\ b|cat|cat > /data/out"#,
        Profile::Common,
    )
    .unwrap();
    assert_eq!(program.count, 3);
    let command = &program.commands[0];
    assert_eq!(program.word(command.args[1]), Some("a b"));
    assert_eq!(program.word(command.args[2]), Some(r"x\q"));
    assert_eq!(program.word(command.args[3]), Some("a b"));
    for source in [
        "echo a; echo b",
        "echo $X",
        "echo x |& cat",
        "echo x 2>file",
        "(echo x)",
        "cat <<END",
        "echo *",
        "echo x >a >b",
        "echo x >out <missing",
    ] {
        assert_eq!(
            parse(source.as_bytes(), Profile::Common).unwrap_err(),
            Error::Unsupported,
            "{source}"
        );
    }
    assert_eq!(
        parse(b"echo 'unfinished", Profile::Common).unwrap_err(),
        Error::Incomplete
    );
    assert_eq!(
        parse(b"echo x |", Profile::Common).unwrap_err(),
        Error::Incomplete
    );
    assert_eq!(
        parse(&vec![b'x'; 512], Profile::Common).unwrap_err(),
        Error::Limit
    );
    assert!(parse(b"echo x | cat | cat | cat", Profile::Common).is_err());
    assert!(parse(b"cat &", Profile::Common).is_err());
    assert_eq!(parse(b"cat &", Profile::Ring3).unwrap().background, 1);
    assert!(common::parse("echo ok | cat").is_ok());
    assert!(common::parse("echo no; echo tail").is_err());
}

#[test]
fn common_profile_generated_inputs_preserve_all_published_abi_bounds() {
    let mut state = 0x123456789u64;
    for length in 0..512 {
        let source: Vec<_> = (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        if let Ok(program) = contract::parse(&source, contract::Profile::Ring3) {
            assert!(program.count <= 3);
            for command in &program.commands[..program.count as usize] {
                assert!(command.argc <= 16);
                for word in &command.args[..command.argc as usize] {
                    assert!(program.word(*word).is_some());
                }
            }
        }
    }
}
