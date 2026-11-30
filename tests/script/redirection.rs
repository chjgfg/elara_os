use crate::support::{fixture, run};
use elara_os::script::{self, Context};
use elara_os::virtual_path::VirtualPath;
use std::{assert, assert_eq, fs};

#[test]
fn descriptors_bind_in_source_order_and_nested_output_retains_event_order() {
    let (root, user) = fixture();
    let report = run(&root, &user, &mut Context::new(VirtualPath::root()), &[
        "-c".into(),
        "(echo first; absent_one; echo last) > /root/both 2>&1; absent_two 2>&1 > /root/only-out; echo err >&2; echo ok".into(),
    ]).unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(report.stdout, b"Unknown script command: absent_two\nok\n");
    assert_eq!(report.stderr, b"err\n");
    assert_eq!(
        fs::read(root.root().join("root/both")).unwrap(),
        b"first\nUnknown script command: absent_one\nlast\n"
    );
    assert!(fs::read(root.root().join("root/only-out"))
        .unwrap()
        .is_empty());
}

#[test]
fn repeated_redirects_stderr_pipes_and_temporary_numeric_descriptors_work() {
    let (root, user) = fixture();
    let report = run(&root, &user, &mut Context::new(VirtualPath::root()), &[
        "-c".into(),
        "echo value > /root/empty > /root/final; absent |& wc -l; echo shared 3>/root/dup 1>&3 3>&-; cat 3</root/dup 0<&3; > /root/created".into(),
    ]).unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(report.stdout, b"1\nshared\n");
    assert!(report.stderr.is_empty(), "{report:?}");
    assert!(fs::read(root.root().join("root/empty")).unwrap().is_empty());
    assert_eq!(
        fs::read(root.root().join("root/final")).unwrap(),
        b"value\n"
    );
    assert!(root.root().join("root/created").is_file());
}

#[test]
fn heredoc_quote_removal_expansion_multiple_bodies_and_tab_stripping_are_distinct() {
    let (root, user) = fixture();
    let source = "X=world; cat <<END\nhello $X \"literal\"\nEND\ncat <<'END'\n$X $(touch /tmp/forbidden) ' ) ;\nEND\ncat <<A <<-B | wc -c\nignored\nA\n\tkept\n\tB\n";
    let report = run(
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &["-c".into(), source.into()],
    )
    .unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(
        report.stdout,
        b"hello world \"literal\"\n$X $(touch /tmp/forbidden) ' ) ;\n5\n"
    );
    assert!(!root.root().join("tmp/forbidden").exists());
}

#[test]
fn subshell_environment_status_exit_trap_and_pipeline_boundaries_are_isolated() {
    let (root, user) = fixture();
    let report = run(&root, &user, &mut Context::new(VirtualPath::root()), &[
        "-c".into(),
        "X=parent; trap 'echo parent-trap' EXIT; (X=child; cd /tmp; echo $X; pwd; exit 9); echo $?:$X; pwd; (echo abc) | wc -c; echo alive".into(),
    ]).unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(
        report.stdout,
        b"child\n/tmp\n9:parent\n/\n4\nalive\nparent-trap\n"
    );
}

#[test]
fn incomplete_heredoc_and_forbidden_controls_have_no_prefix_effects() {
    let (root, user) = fixture();
    let mut context = Context::new(VirtualPath::root());
    assert!(run(
        &root,
        &user,
        &mut context,
        &[
            "-c".into(),
            "touch /tmp/forbidden; cat <<END\nbody\n".into()
        ]
    )
    .is_err());
    assert!(!root.root().join("tmp/forbidden").exists());
    assert!(script::interactive::prepare("touch /tmp/forbidden; (su root)").is_err());
    assert!(script::parser::parse("touch /tmp/forbidden; echo 99>/tmp/x").is_err());
}

#[test]
fn closed_input_is_lazy_and_closed_stderr_does_not_escape_to_parent() {
    let report = crate::support::execute(
        "echo yes 0<&-; cat 0<&-; echo $?; absent 2>&-; echo $?; echo done",
    );
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(report.stdout, b"yes\n1\n1\ndone\n");
    let errors = String::from_utf8(report.stderr).unwrap();
    assert!(errors.contains("input descriptor is closed"), "{errors}");
    assert!(!errors.contains("Unknown script command"), "{errors}");
    assert!(
        !errors.contains("descriptor is closed\nError: descriptor"),
        "{errors}"
    );
}

#[test]
fn substitution_capacity_failure_cannot_assign_partial_value_or_execute_tail() {
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/large"), std::vec![b'x'; 131072]).unwrap();
    let report = run(
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[
            "-c".into(),
            "X=$(cat /tmp/large); touch /root/forbidden-tail".into(),
        ],
    )
    .unwrap();
    assert_eq!(report.status, 2, "{report:?}");
    assert!(report.stdout.is_empty());
    assert!(String::from_utf8_lossy(&report.stderr)
        .contains("command substitution output limit exceeded"));
    assert!(!root.root().join("root/forbidden-tail").exists());
}
