//! Explicit in-memory fixture, never the host wall clock or host CMOS.
#[path = "../../src/device/rtc.rs"]
mod rtc_device;
#[allow(dead_code, unused_imports)]
#[path = "../../src/timekeeping/mod.rs"]
mod timekeeping;
use std::io::{self, BufRead, Read};
use std::{eprintln, println};
use timekeeping::*;

struct Fixture {
    registers: [u8; 128],
    unavailable: bool,
}
impl rtc_device::RtcBus for Fixture {
    fn read(&mut self, r: u8) -> Result<u8, RtcError> {
        if self.unavailable {
            return Err(RtcError::Io);
        }
        Ok(self.registers[usize::from(r)])
    }
    fn write(&mut self, r: u8, value: u8) -> Result<(), RtcError> {
        if self.unavailable {
            return Err(RtcError::Io);
        }
        self.registers[usize::from(r)] = value;
        Ok(())
    }
}
fn execute(
    service: &mut TimeService,
    domain: &ClockDomain,
    fixture: &mut Fixture,
    authority: CommandAuthority<'_>,
    input: &str,
    ticks: u64,
) -> i32 {
    let mut rtc = rtc_device::RtcCommandAdapter {
        bus: fixture,
        policy: CenturyPolicy::Register(0x32),
    };
    match execute_command(service, domain.sample(ticks), &mut rtc, authority, input) {
        Ok(output) => {
            println!("{}", output.as_str());
            0
        }
        Err(error) => {
            let code = match error {
                CommandError::Syntax => 2,
                CommandError::Unauthorized | CommandError::Clock(ServiceError::Unauthorized) => 3,
                CommandError::Clock(_) => 4,
                CommandError::Rtc(_) => 5,
                CommandError::Output => 6,
            };
            eprintln!("ERROR {:?} exit={}", error, code);
            code
        }
    }
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut role = 0;
    let mut unavailable = false;
    let mut rest = Vec::new();
    for arg in &args {
        match arg.as_str() {
            "--fixture-control" => role = 1,
            "--fixture-rtc-write" => role = 2,
            "--rtc-unavailable" => unavailable = true,
            _ => rest.push(arg.as_str()),
        }
    }
    eprintln!("ADAPTER=in_memory_fixture ticks=explicit rate=3/1Hz host_clock=unused authority=fixture_only");
    let domain = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    let (mut service, control, permit) = TimeService::bootstrap(&domain).unwrap();
    let initial = UtcDateTime::new(2000, 1, 1, 0, 0, 0).unwrap();
    service
        .initialize(
            domain.sample(0),
            initial.to_timestamp().unwrap(),
            ClockSource::Rtc,
            &control,
        )
        .unwrap();
    let fields = encode_rtc(initial, RtcMode::Bcd24).unwrap();
    let mut fixture = Fixture {
        registers: [0; 128],
        unavailable,
    };
    for (r, v) in [
        (0, fields.second),
        (2, fields.minute),
        (4, fields.hour),
        (7, fields.day),
        (8, fields.month),
        (9, fields.year),
        (0x32, fields.century.unwrap()),
        (0xb, fields.status_b),
        (0xd, fields.status_d),
    ] {
        fixture.registers[r] = v;
    }
    let authority = || match role {
        1 => CommandAuthority::Control(&control),
        2 => CommandAuthority::RtcWrite(&permit),
        _ => CommandAuthority::ReadOnly,
    };
    let code = if rest.as_slice() == ["--batch"] {
        let mut ticks = 0u64;
        let mut input = io::stdin().lock();
        let mut code = 0;
        for index in 0..=128 {
            let mut line = Vec::new();
            let n = Read::by_ref(&mut input)
                .take(98)
                .read_until(b'\n', &mut line)
                .unwrap_or(98);
            if n == 0 {
                break;
            }
            if index == 128 || n > 97 {
                code = 2;
                break;
            }
            let Ok(text) = core::str::from_utf8(&line) else {
                code = 2;
                break;
            };
            let text = text.trim_end_matches(['\r', '\n']);
            if let Some(value) = text.strip_prefix("fixture-tick ") {
                let Ok(value) = value.parse() else {
                    code = 2;
                    break;
                };
                ticks = value;
                continue;
            }
            code = execute(
                &mut service,
                &domain,
                &mut fixture,
                authority(),
                text,
                ticks,
            );
            if code != 0 {
                break;
            }
        }
        code
    } else {
        execute(
            &mut service,
            &domain,
            &mut fixture,
            authority(),
            &rest.join(" "),
            0,
        )
    };
    std::process::exit(code);
}
