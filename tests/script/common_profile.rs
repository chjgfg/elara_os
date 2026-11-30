use crate::support::{fixture, run};
use elara_os::script::Context;
use elara_os::virtual_path::VirtualPath;
use std::{assert, assert_eq, fs};

#[test]
fn common_profile_stored_line_endings_preserve_literal_words_and_check_only() {
    let (root, user) = fixture();
    let mut context = Context::new(VirtualPath::root());
    for ending in ["\n", "\r\n"] {
        fs::write(
            root.root().join("tmp/common"),
            ["echo '$X|*'", ending].concat(),
        )
        .unwrap();
        let report = run(
            &root,
            &user,
            &mut context,
            &["--profile".into(), "common-v1".into(), "/tmp/common".into()],
        )
        .unwrap();
        assert_eq!(report.status, 0, "{report:?}");
        assert_eq!(report.stdout, b"$X|*\n");
    }
    fs::write(
        root.root().join("tmp/common"),
        b"echo forbidden > /root/profile-guard\n",
    )
    .unwrap();
    let checked = run(
        &root,
        &user,
        &mut context,
        &[
            "--profile".into(),
            "common-v1".into(),
            "-n".into(),
            "/tmp/common".into(),
        ],
    )
    .unwrap();
    assert_eq!(checked.status, 0);
    assert!(!root.root().join("root/profile-guard").exists());
}

#[test]
fn common_profile_never_trims_a_second_command_or_falls_back_to_rich_grammar() {
    let (root, user) = fixture();
    let mut context = Context::new(VirtualPath::root());
    fs::write(
        root.root().join("tmp/common"),
        b"echo forbidden > /root/profile-guard\necho tail\n",
    )
    .unwrap();
    assert!(run(
        &root,
        &user,
        &mut context,
        &["--profile".into(), "common-v1".into(), "/tmp/common".into(),]
    )
    .is_err());
    assert!(!root.root().join("root/profile-guard").exists());
    assert!(run(
        &root,
        &user,
        &mut context,
        &[
            "--profile".into(),
            "unknown-v1".into(),
            "-c".into(),
            "echo forbidden > /root/profile-guard".into(),
        ]
    )
    .is_err());
    assert!(!root.root().join("root/profile-guard").exists());
}
