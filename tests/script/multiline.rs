use crate::support::{fixture, transcript};
use std::io::Cursor;
use std::{assert, assert_eq, vec};

#[test]
fn multiline_prompt_quotes_blocks_and_pipeline_execute_as_whole_programs() {
    let text = transcript("X='first\nsecond'\necho \"$X\"\nf() {\n echo \"$1\"\n}\nfor x in a b; do\n f \"$x\"\ndone\nif true; then\n echo branch\nfi\nprintf '%s\\n' one two |\n wc -l\nfalse ||\n echo recovered\necho joined\\\nword\nexit 0\n");
    assert!(
        text.contains("first\nsecond\na\nb\nbranch\n2\nrecovered\njoinedword\nBye.\n"),
        "{text}"
    );
    assert!(!text.contains("Error:"), "{text}");
}

#[test]
fn incomplete_eof_rejects_the_entire_program_without_prefix_effects() {
    for source in [
        "touch /root/prefix; if true; then",
        "touch /root/prefix; echo 'open",
        "touch /root/prefix; echo $(echo open",
        "touch /root/prefix; true |",
        "touch /root/prefix; echo end\\",
    ] {
        let (root, _) = fixture();
        let mut input = Cursor::new(std::format!("\n{source}\n").into_bytes());
        let mut output = Vec::new();
        let status = elara_os::shell::run_status(&mut input, &mut output, false, &root).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(status, 2, "{source}: {output}");
        assert!(
            output.contains("unexpected end of input"),
            "{source}: {output}"
        );
        assert!(!root.root().join("root/prefix").exists(), "{source}");
    }
}

#[test]
fn multiline_session_controls_are_rejected_before_any_prefix_effect() {
    let (root, _) = fixture();
    let mut input = Cursor::new(
        b"\nif true; then\n touch /root/prefix\n su root\nfi\necho recovered\nexit 0\n",
    );
    let mut output = Vec::new();
    assert_eq!(
        elara_os::shell::run_status(&mut input, &mut output, false, &root).unwrap(),
        0
    );
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.contains("session controls require a standalone command"),
        "{output}"
    );
    assert!(output.contains("recovered\nBye.\n"), "{output}");
    assert!(!root.root().join("root/prefix").exists());
}

#[test]
fn damaged_continuation_ends_session_without_executing_its_tail() {
    let (root, _) = fixture();
    let mut input = Cursor::new(b"\nif true; then\n\xff\ntouch /root/tail\nfi\nexit 0\n");
    let mut output = Vec::new();
    assert_eq!(
        elara_os::shell::run_status(&mut input, &mut output, false, &root).unwrap(),
        2
    );
    assert!(!root.root().join("root/tail").exists());
}

#[test]
fn oversized_multiline_program_never_executes_its_prefix_or_tail() {
    let (root, _) = fixture();
    let mut input = b"\ntouch /root/prefix; echo '".to_vec();
    input.extend_from_slice(&vec![b'a'; 40000]);
    input.push(b'\n');
    input.extend_from_slice(&vec![b'b'; 40000]);
    input.extend_from_slice(b"'\ntouch /root/tail\nexit 0\n");
    let mut output = Vec::new();
    assert_eq!(
        elara_os::shell::run_status(&mut Cursor::new(input), &mut output, false, &root).unwrap(),
        2
    );
    assert!(!root.root().join("root/prefix").exists());
    assert!(!root.root().join("root/tail").exists());
}
