//! Tests use the same public library as the actual elara-host binary.
#[path = "script/jobs.rs"]
mod job_tests;
#[path = "script/cancellation.rs"]
mod cancellation_tests;
#[path = "script/streaming.rs"]
mod stream_tests;
#[path = "script/pipe.rs"]
mod pipe_tests;
#[path = "script/case.rs"]
mod case_tests;
#[path = "script/declarations.rs"]
mod declaration_tests;
#[path = "script/expansions.rs"]
mod expansion_tests;
#[path = "script/fd.rs"]
mod fd_tests;
#[path = "script/fs_commands.rs"]
mod fs_command_tests;
#[path = "script/globbing.rs"]
mod glob_tests;
#[path = "script/interactive.rs"]
mod interactive_tests;
#[path = "script/lexer.rs"]
mod lexer_tests;
#[path = "script/nested.rs"]
mod nested_tests;
#[path = "script/parser.rs"]
mod parser_tests;
#[path = "script/runtime.rs"]
mod runtime_tests;
#[path = "script/shell.rs"]
mod shell_tests;
#[path = "script/support.rs"]
mod support;

#[path = "script/execution.rs"]
mod execution_tests;
#[path = "script/privilege.rs"]
mod privilege_tests;

#[path = "script/vfs.rs"]
mod vfs_tests;

#[path = "script/resources.rs"]
mod resource_tests;

#[path = "script/application.rs"]
mod application_tests;

#[path = "script/multiline.rs"]
mod multiline_tests;

#[path = "script/redirection.rs"]
mod redirection_tests;

#[path = "script/data_stream.rs"]
mod data_stream_tests;

#[path = "script/common_profile.rs"]
mod common_profile_tests;
