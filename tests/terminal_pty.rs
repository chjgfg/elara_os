#![forbid(unsafe_code)]

#[cfg(windows)]
mod windows_console {
    use portable_pty::{native_pty_system, Child, CommandBuilder, PtySize};
    use std::io::{Read, Write};
    use std::path::Path;
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use std::{assert, env, format, fs, println};

    struct OwnedChild(Box<dyn Child + Send + Sync>);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
            }
        }
    }

    fn wait_for(
        receiver: &Receiver<Vec<u8>>,
        captured: &mut Vec<u8>,
        writer: &mut dyn Write,
        cursor_answered: &mut bool,
        needle: &str,
        since: usize,
    ) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let text = String::from_utf8_lossy(captured);
            // ConPTY asks the terminal emulator for the initial cursor position.
            if !*cursor_answered && text.contains("\x1b[6n") {
                writer.write_all(b"\x1b[1;1R").unwrap();
                writer.flush().unwrap();
                *cursor_answered = true;
            }
            if String::from_utf8_lossy(&captured[since..]).contains(needle) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let chunk = receiver.recv_timeout(remaining).unwrap_or_else(|error| {
                std::panic!("ConPTY did not produce {needle:?}: {error}; transcript={text:?}")
            });
            captured.extend_from_slice(&chunk);
        }
    }

    fn wait_effect(
        receiver: &Receiver<Vec<u8>>,
        captured: &mut Vec<u8>,
        path: &Path,
        expected: &[u8],
    ) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while fs::read(path).ok().as_deref() != Some(expected) {
            assert!(
                Instant::now() < deadline,
                "missing effect {}; transcript={:?}",
                path.display(),
                String::from_utf8_lossy(captured)
            );
            if let Ok(chunk) = receiver.recv_timeout(Duration::from_millis(25)) {
                captured.extend(chunk);
            }
        }
    }

    #[test]
    fn native_password_input_is_hidden_and_normal_echo_is_restored() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = project
            .join("target/test-data")
            .join(format!("native-tty-{nonce}"));
        fs::create_dir_all(&fixture).unwrap();
        let root = fixture.join("os-root");
        let configuration = fixture.join("runtime.env");
        fs::write(
            &configuration,
            format!("ELARA_DATA_ROOT={}\n", root.display()).as_bytes(),
        )
        .unwrap();
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 30,
                cols: 100,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = [0u8; 4096];
            while let Ok(count) = reader.read(&mut bytes) {
                if count == 0 || sender.send(bytes[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_elara-host"));
        command.arg(&configuration);
        command.cwd(project);
        command.env("TERM", "xterm-256color");
        let mut child = OwnedChild(pair.slave.spawn_command(command).unwrap());
        drop(pair.slave);
        let mut captured = Vec::new();
        let mut cursor_answered = false;
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "New password for root:",
            0,
        );
        // Model a human typing after the prompt; this is not a fast-paste test.
        thread::sleep(Duration::from_millis(100));
        let checkpoint = captured.len();
        writer.write_all(b"NativeRootSecret_9284\r").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "Retype new password:",
            checkpoint,
        );
        thread::sleep(Duration::from_millis(100));
        let checkpoint = captured.len();
        writer.write_all(b"NativeRootSecret_9284\r").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            checkpoint,
        );
        assert!(!String::from_utf8_lossy(&captured).contains("NativeRootSecret_9284"));

        // Before Enter, the command can only appear through restored input echo.
        let checkpoint = captured.len();
        writer.write_all(b"echo TERM_ECHO_CONTROL").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "echo TERM_ECHO_CONTROL",
            checkpoint,
        );
        let checkpoint = captured.len();
        writer.write_all(b"\r").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            checkpoint,
        );
        let checkpoint = captured.len();
        writer.write_all(b"exit\r").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "Bye.",
            checkpoint,
        );
        assert!(child.0.wait().unwrap().success());
        let text = String::from_utf8_lossy(&captured);
        assert!(!text.contains("NativeRootSecret_9284"));
        assert!(text.contains("Password set for root."));
        assert!(!fs::read_to_string(root.join("etc/shadow"))
            .unwrap()
            .contains("NativeRootSecret_9284"));
        assert!(!fs::read_to_string(root.join("var/log/elara.log"))
            .unwrap()
            .contains("NativeRootSecret_9284"));
        println!("PASS: native ConPTY password hidden; ordinary input echo restored; exit 0; no plaintext in shadow/log.");
    }
    #[test]
    fn native_editor_keys_history_completion_multiline_and_cancel_have_real_effects() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = project
            .join("target/test-data")
            .join(format!("editor-tty-{nonce}"));
        fs::create_dir_all(&fixture).unwrap();
        let root = fixture.join("os-root");
        let config = fixture.join("runtime.env");
        fs::write(&config, format!("ELARA_DATA_ROOT={}\n", root.display())).unwrap();
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 30,
                cols: 100,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(count) = reader.read(&mut bytes) {
                if count == 0 || sender.send(bytes[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_elara-host"));
        command.arg(&config);
        command.cwd(project);
        command.env("TERM", "xterm-256color");
        let mut child = OwnedChild(pair.slave.spawn_command(command).unwrap());
        drop(pair.slave);
        let mut captured = Vec::new();
        let mut cursor_answered = false;
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "New password for root:",
            0,
        );
        writer.write_all(b"\r").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            0,
        );
        {
            let mut effect = |keys: &[u8], path: &str, expected: &[u8]| {
                writer.write_all(keys).unwrap();
                writer.flush().unwrap();
                wait_effect(&receiver, &mut captured, &root.join(path), expected);
            };
            effect(
                b"echo ac\x1b[Db\x1b[F > /tmp/edited\r",
                "tmp/edited",
                b"abc\n",
            );
            effect(b"printf h >> /tmp/history\r", "tmp/history", b"h");
            effect(b"\x1b[A\r", "tmp/history", b"hh");
            effect(
                b"printf draft > /tmp/draft\x1b[A\x1b[B\r",
                "tmp/draft",
                b"draft",
            );
            effect(b"whoa\t > /tmp/identity\r", "tmp/identity", b"root\n");
            effect(
                b"my_function() { echo function-tab; }; touch /tmp/function-ready\r",
                "tmp/function-ready", b"",
            );
            effect(b"my_f\t > /tmp/function-output\r", "tmp/function-output", b"function-tab\n");
            effect(
                b"echo spaced > '/tmp/name with $dollar'\r",
                "tmp/name with $dollar", b"spaced\n",
            );
            effect(b"cat /tmp/name\t > /tmp/spaced-completed\r", "tmp/spaced-completed", b"spaced\n");
            effect(
                b"echo file-content > /tmp/completion-file\r",
                "tmp/completion-file",
                b"file-content\n",
            );
            effect(
                b"cat /tmp/completion-f\t > /tmp/completed\r",
                "tmp/completed",
                b"file-content\n",
            );
            effect(
                b"echo 'first\rsecond' > /tmp/multiline\r",
                "tmp/multiline",
                b"first\nsecond\n",
            );
            effect(
                "echo a中🙂b\x1b[D\x7f\x1b[F > /tmp/unicode\r".as_bytes(),
                "tmp/unicode",
                "a中b\n".as_bytes(),
            );
        }
        // Send control keys only after the editor has displayed the matching
        // prompt. A completed filesystem write is not an input-ready signal.
        let since = String::from_utf8_lossy(&captured)
            .rfind("/tmp/unicode")
            .map_or(captured.len(), |at| at + "/tmp/unicode".len());
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            since,
        );
        let since = captured.len();
        writer
            .write_all(b"touch /tmp/no-prefix; if true; then\r")
            .unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "\r\n>",
            since,
        );
        let since = captured.len();
        writer.write_all(b"\x03").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            since,
        );
        writer.write_all(b"echo $? > /tmp/cancel-status\r").unwrap();
        writer.flush().unwrap();
        wait_effect(
            &receiver,
            &mut captured,
            &root.join("tmp/cancel-status"),
            b"130\n",
        );
        let since = String::from_utf8_lossy(&captured)
            .rfind("/tmp/cancel-status")
            .map_or(captured.len(), |at| at + "/tmp/cancel-status".len());
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "root@elara:/>",
            since,
        );
        assert!(!root.join("tmp/no-prefix").exists());
        writer.write_all(b"\x04").unwrap();
        writer.flush().unwrap();
        wait_for(
            &receiver,
            &mut captured,
            &mut *writer,
            &mut cursor_answered,
            "Bye.",
            0,
        );
        assert!(child.0.wait().unwrap().success());
        println!("PASS: native line editing, history/draft, command/path Tab, Unicode, multiline, Ctrl-C and EOF.");
    }
}
