use crate::support::fixture;
use elara_os::script::{
    modules::{Dispatch, ModuleCommands, Request},
    parser, runtime, Context,
};
use elara_os::virtual_path::VirtualPath;
use std::io::{self, Write};
use std::{assert, assert_eq, fs, vec};

struct NoModules;
impl ModuleCommands for NoModules {
    fn execute(&mut self, _: Request<'_>) -> Result<Dispatch, String> {
        Ok(Dispatch::Unsupported)
    }
}

#[test]
fn background_wait_delivers_large_channels_and_retires_private_spools() {
    let (root, _) = fixture();
    let bytes = vec![b'b'; 2 * 1024 * 1024];
    fs::write(root.root().join("tmp/background"), &bytes).unwrap();
    let text = crate::support::transcript_in(&root,
        "f() { cat /tmp/background; cat /tmp/background >&2; }\nf &\nwait %1 > /root/job-out 2> /root/job-err\nexit 0\n");
    assert!(!text.contains("Error:"), "{text}");
    let out = fs::read(root.root().join("root/job-out")).unwrap();
    assert!(
        out == [bytes.as_slice(), b"[1] exited 0\n"].concat(),
        "stdout length={}, transcript={text}",
        out.len()
    );
    let err = fs::read(root.root().join("root/job-err")).unwrap();
    assert!(err == bytes, "stderr length={}", err.len());
    for entry in fs::read_dir(root.root().join("tmp")).unwrap() {
        assert!(!entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".shell-job-"));
    }
    assert_eq!(root.recover_tasks().unwrap().deferred, 0);
}

#[test]
fn filesystem_module_output_uses_sink_instead_of_a_64k_adapter() {
    let (root, _) = fixture();
    let directory = root.root().join("tmp/listing");
    fs::create_dir(&directory).unwrap();
    let mut expected = b"/tmp/listing\n".to_vec();
    for n in 0..400 {
        let name = std::format!("{n:04}-{}", "x".repeat(175));
        fs::write(directory.join(&name), b"").unwrap();
        expected.extend_from_slice(std::format!("/tmp/listing/{name}\n").as_bytes());
    }
    let text = crate::support::transcript_in(&root, "find /tmp/listing > /root/listing\nexit 0\n");
    assert!(!text.contains("Error:"), "{text}");
    let actual = fs::read(root.root().join("root/listing")).unwrap();
    assert!(
        actual == expected,
        "listing length={}, expected={}",
        actual.len(),
        expected.len()
    );
}

#[test]
fn pipeline_stderr_streams_mebibytes_and_sink_failure_stops_the_tail() {
    let (root, user) = fixture();
    let bytes = vec![b'e'; 2 * 1024 * 1024];
    fs::write(root.root().join("tmp/errors"), &bytes).unwrap();
    let ast = parser::parse("f() { cat /tmp/errors >&2; echo ok; }; f | cat").unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let delivered = runtime::execute_to(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
        &mut out,
        &mut err,
    );
    assert_eq!(delivered.report.status, 0, "{:?}", delivered.report);
    assert_eq!(
        err.len(),
        bytes.len(),
        "pipeline stderr must not use report capture"
    );
    assert_eq!(err, bytes);
    assert_eq!(out, b"ok\n");
    assert!(delivered.report.stderr.is_empty());

    struct RejectAfter(usize);
    impl Write for RejectAfter {
        fn write(&mut self, source: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stderr sink failed",
                ));
            }
            let count = source.len().min(self.0).min(37);
            self.0 -= count;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let ast = parser::parse(
        "f() { cat /tmp/errors >&2; touch /root/stage-tail; }; f | cat; touch /root/program-tail",
    )
    .unwrap();
    let delivered = runtime::execute_to(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
        &mut Vec::new(),
        &mut RejectAfter(10003),
    );
    assert_ne!(delivered.report.status, 0);
    assert_eq!(delivered.stderr_written, 10003);
    assert!(!root.root().join("root/stage-tail").exists());
    assert!(!root.root().join("root/program-tail").exists());
}

#[test]
fn final_sinks_and_function_redirects_deliver_mebibytes_without_report_capture() {
    let (root, user) = fixture();
    let bytes: Vec<_> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    fs::write(root.root().join("tmp/large"), &bytes).unwrap();
    let ast = parser::parse(
        "f() { cat \"$1\"; }; f /tmp/large; f /tmp/large >&2; f /tmp/large > /root/copied",
    )
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let delivered = runtime::execute_to(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
        &mut out,
        &mut err,
    );
    assert_eq!(delivered.report.status, 0, "{:?}", delivered.report);
    assert_eq!(delivered.stdout_written, bytes.len() as u64);
    assert_eq!(delivered.stderr_written, bytes.len() as u64);
    assert!(delivered.report.stdout.is_empty() && delivered.report.stderr.is_empty());
    assert_eq!(out, bytes);
    assert_eq!(err, bytes);
    assert_eq!(fs::read(root.root().join("root/copied")).unwrap(), bytes);
}

#[test]
fn short_writes_and_sink_failure_preserve_exact_progress_and_stop_effects() {
    struct Limited {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for Limited {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(37).min(self.limit - self.bytes.len());
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected sink failure",
                ));
            }
            self.bytes.extend_from_slice(&bytes[..count]);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/large"), vec![b'x'; 131072]).unwrap();
    let ast =
        parser::parse("echo once >> /root/effects; cat /tmp/large; touch /root/forbidden-tail")
            .unwrap();
    let mut out = Limited {
        bytes: Vec::new(),
        limit: 10003,
    };
    let mut err = Vec::new();
    let delivered = runtime::execute_to(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
        &mut out,
        &mut err,
    );
    assert_eq!(delivered.report.status, 1, "{:?}", delivered.report);
    assert_eq!(delivered.stdout_written, 10003);
    assert_eq!(out.bytes, vec![b'x'; 10003]);
    assert_eq!(
        fs::read(root.root().join("root/effects")).unwrap(),
        b"once\n"
    );
    assert!(!root.root().join("root/forbidden-tail").exists());
}

#[test]
fn functions_groups_and_redirects_use_bounded_concurrent_pipes() {
    use elara_os::script::streaming::{QueueSnapshot, StageOutcome, Strategy};
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/large"), vec![b'x'; 2 * 1024 * 1024]).unwrap();
    let ast = parser::parse("f() { cat \"$1\"; }; g() { cat; }; f /tmp/large | g | wc -c > /root/count; (cat /tmp/large) | wc -c").unwrap();
    let report = runtime::execute(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
    );
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(report.stdout, b"2097152\n");
    assert_eq!(
        fs::read(root.root().join("root/count")).unwrap(),
        b"2097152\n"
    );
    assert_eq!(report.pipelines.len(), 2);
    for pipeline in &report.pipelines {
        assert!(
            std::matches!(pipeline.strategy, Strategy::Streaming { .. }),
            "{pipeline:?}"
        );
        assert!(pipeline
            .stage_statuses
            .iter()
            .all(|s| *s == StageOutcome::Exited(0)));
        for queue in &pipeline.queues {
            assert!(
                std::matches!(queue, QueueSnapshot::Known(stats) if stats.peak_queued_bytes <= 32768)
            );
        }
    }
}

#[test]
fn interpreter_producer_early_close_terminates_without_replay() {
    use elara_os::script::streaming::StageOutcome;
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/large"), vec![b'x'; 2 * 1024 * 1024]).unwrap();
    let ast = parser::parse("f() { echo once >> /root/effects; cat /tmp/large; touch /root/forbidden-tail; }; f | true; echo alive").unwrap();
    let report = runtime::execute(
        &ast,
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &[],
        &mut NoModules,
    );
    assert_eq!(report.status, 0, "{report:?}");
    assert_eq!(report.stdout, b"alive\n");
    assert!(report.stderr.is_empty(), "{report:?}");
    assert_eq!(
        report.pipelines[0].stage_statuses,
        vec![StageOutcome::Exited(141), StageOutcome::Exited(0)]
    );
    assert_eq!(
        fs::read(root.root().join("root/effects")).unwrap(),
        b"once\n"
    );
    assert!(!root.root().join("root/forbidden-tail").exists());
}

#[test]
fn shared_module_descriptor_streams_do_not_hold_the_table_across_pipe_waits() {
    let (root, _) = fixture();
    let bytes = vec![b'x'; 2 * 1024 * 1024];
    fs::write(root.root().join("tmp/large"), &bytes).unwrap();
    let text = crate::support::transcript_in(&root, "fd open /tmp/large read\nfd open /root/copied create\nfd read 0:1 2097152 | fd write 1:1\nfd readat 1:1 0 2097152 | wc -c\nf() { cat; }\ncat /tmp/large | sh -c 'f' | wc -c > /root/complex-count\nfd closeall\nexit 0\n");
    assert!(!text.contains("Error:"), "{text}");
    assert!(text.contains("2097152\n2097152\n"), "{text}");
    assert_eq!(fs::read(root.root().join("root/copied")).unwrap(), bytes);
    assert_eq!(
        fs::read(root.root().join("root/complex-count")).unwrap(),
        b"2097152\n"
    );
}
