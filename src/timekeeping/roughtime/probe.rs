//! Read-only host reachability/interop probe. Never changes the host clock.
//! This binary is NOT a Ring3 or NIC acceptance result.
use elara_roughtime::{request, verify, Policy, MAX_RESPONSE_BYTES};
use std::{
    env,
    fmt::Write,
    net::UdpSocket,
    process::ExitCode,
    time::{Duration, Instant},
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}
fn decode(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.is_ascii() {
        return Err("expected 32-byte hex argument".into());
    }
    let mut out = [0; 32];
    for (i, value) in out.iter_mut().enumerate() {
        *value = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}
fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        return Err("usage: probe SERVER:PORT PINNED_KEY_HEX FRESH_NONCE_HEX".into());
    }
    let key = decode(&args[2])?;
    let nonce = decode(&args[3])?;
    let packet = request(&key, &nonce).map_err(|e| format!("request: {e:?}"))?;
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.connect(&args[1]).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    println!(
        "ROUGHTIME_HOST_REQUEST peer={} key={} nonce={} hex={}",
        socket.peer_addr().map_err(|e| e.to_string())?,
        hex(&key),
        hex(&nonce),
        hex(&packet)
    );
    let at = Instant::now();
    let sent = socket.send(&packet).map_err(|e| e.to_string())?;
    if sent != packet.len() {
        return Err("short UDP send".into());
    }
    let mut reply = [0; MAX_RESPONSE_BYTES + 1];
    let count = socket
        .recv(&mut reply)
        .map_err(|e| format!("UDP receive: {e}"))?;
    let elapsed = u64::try_from(at.elapsed().as_nanos()).map_err(|e| e.to_string())?;
    println!(
        "ROUGHTIME_HOST_RESPONSE rtt_ns={elapsed} hex={}",
        hex(&reply[..count])
    );
    let reading = verify(
        &key,
        &nonce,
        &reply[..count],
        elapsed,
        Policy {
            max_radius_seconds: 5,
            max_round_trip_ns: 3_000_000_000,
        },
    )
    .map_err(|e| format!("verify: {e:?}"))?;
    println!("ROUGHTIME_HOST_VERIFIED midpoint={} uncertainty_ns={} version={} provenance={} ring3=false clock_changes=0",
        reading.midpoint_seconds(), reading.uncertainty_ns().map_err(|e| format!("{e:?}"))?,
        reading.version(), hex(&reading.provenance()));
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ROUGHTIME_HOST_FAILED {error}");
            ExitCode::FAILURE
        }
    }
}
