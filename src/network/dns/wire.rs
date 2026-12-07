//! DNS codec with fixed storage, bounded work and backwards-only pointers.
use super::{
    Address, EdnsConfig, EdnsFallback, EdnsStatus, Failure, Name, RecordType, Resolution,
    ADDRESSES, MESSAGE_BYTES,
};
const RECORDS: usize = 32;
fn word(bytes: &[u8], at: usize) -> Result<u16, Failure> {
    let b = bytes.get(at..at + 2).ok_or(Failure::Malformed)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}
fn long(bytes: &[u8], at: usize) -> Result<u32, Failure> {
    let b = bytes.get(at..at + 4).ok_or(Failure::Malformed)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn ttl(bytes: &[u8], at: usize) -> Result<u32, Failure> {
    let value = long(bytes, at)?;
    Ok(if value & 0x8000_0000 != 0 { 0 } else { value })
}
fn name(bytes: &[u8], cursor: &mut usize) -> Result<Name, Failure> {
    let mut out = Name {
        bytes: [0; 255],
        len: 0,
    };
    let mut at = *cursor;
    let mut end = None;
    let mut length = 0usize;
    for _ in 0..128 {
        let label = *bytes.get(at).ok_or(Failure::Malformed)?;
        if label & 0xc0 == 0xc0 {
            let next = word(bytes, at)? as usize & 0x3fff;
            if next < 12 || next >= at {
                return Err(Failure::Malformed);
            }
            if end.is_none() {
                end = Some(at + 2);
            }
            at = next;
        } else if label & 0xc0 != 0 {
            return Err(Failure::Malformed);
        } else {
            let count = label as usize;
            let part = bytes
                .get(at + 1..at + 1 + count)
                .ok_or(Failure::Malformed)?;
            if length + count + 1 > 255 {
                return Err(Failure::Malformed);
            }
            out.bytes[length] = label;
            for (i, b) in part.iter().enumerate() {
                out.bytes[length + i + 1] = b.to_ascii_lowercase();
            }
            length += count + 1;
            at += count + 1;
            if count == 0 {
                out.len = length as u8;
                *cursor = end.unwrap_or(at);
                return Ok(out);
            }
        }
    }
    Err(Failure::Malformed)
}
pub(super) fn query(
    id: u16,
    wanted: Name,
    kind: RecordType,
    out: &mut [u8; MESSAGE_BYTES],
) -> usize {
    out.fill(0);
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2] = 1; // RD; no EDNS or DNSSEC assertion.
    out[5] = 1;
    let end = 12 + wanted.len as usize;
    out[12..end].copy_from_slice(wanted.as_wire());
    out[end..end + 2].copy_from_slice(&(kind as u16).to_be_bytes());
    out[end + 3] = 1; // IN
    end + 4
}
#[derive(Clone, Copy)]
struct Record {
    owner: Name,
    kind: u16,
    ttl: u32,
    start: usize,
    end: usize,
    answer: bool,
    authority: bool,
}
fn read_record(
    bytes: &[u8],
    cursor: &mut usize,
    answer: bool,
    authority: bool,
) -> Result<Record, Failure> {
    let owner = name(bytes, cursor)?;
    let at = *cursor;
    let kind = word(bytes, at)?;
    let class = word(bytes, at + 2)?;
    let ttl = ttl(bytes, at + 4)?;
    let start = at + 10;
    let end = start + word(bytes, at + 8)? as usize;
    if end > bytes.len() || class != 1 {
        return Err(Failure::Malformed);
    }
    match kind {
        1 if end - start != 4 => return Err(Failure::Malformed),
        28 if end - start != 16 => return Err(Failure::Malformed),
        2 | 5 | 12 => {
            let mut at = start;
            name(bytes, &mut at)?;
            if at != end {
                return Err(Failure::Malformed);
            }
        }
        6 => {
            let mut at = start;
            name(bytes, &mut at)?;
            name(bytes, &mut at)?;
            if at + 20 != end {
                return Err(Failure::Malformed);
            }
        }
        _ => {}
    }
    *cursor = end;
    Ok(Record {
        owner,
        kind,
        ttl,
        start,
        end,
        answer,
        authority,
    })
}
pub(super) fn response(
    bytes: &[u8],
    id: u16,
    wanted: Name,
    kind: RecordType,
) -> Result<(Resolution, u32), Failure> {
    response_bounded(bytes, id, wanted, kind, MESSAGE_BYTES)
}
pub(super) fn tcp_response(
    bytes: &[u8],
    id: u16,
    wanted: Name,
    kind: RecordType,
) -> Result<(Resolution, u32), Failure> {
    response_bounded(bytes, id, wanted, kind, 65_535)
}
fn response_bounded(
    bytes: &[u8],
    id: u16,
    wanted: Name,
    kind: RecordType,
    maximum: usize,
) -> Result<(Resolution, u32), Failure> {
    decode_response(
        bytes,
        id,
        wanted,
        kind,
        maximum,
        None,
        maximum > MESSAGE_BYTES,
    )
    .map(|(answer, _)| answer)
}
pub(super) fn edns_response(
    bytes: &[u8],
    id: u16,
    wanted: Name,
    kind: RecordType,
    config: EdnsConfig,
    tcp: bool,
) -> Result<((Resolution, u32), EdnsStatus), Failure> {
    let maximum = if tcp {
        65_535
    } else {
        config.udp_payload_size() as usize
    };
    decode_response(bytes, id, wanted, kind, maximum, Some(config), tcp)
}
fn decode_response(
    bytes: &[u8],
    id: u16,
    wanted: Name,
    kind: RecordType,
    maximum: usize,
    edns: Option<EdnsConfig>,
    tcp: bool,
) -> Result<((Resolution, u32), EdnsStatus), Failure> {
    if bytes.len() < 12 || bytes.len() > maximum {
        return Err(Failure::Malformed);
    }
    let flags = word(bytes, 2)?;
    if word(bytes, 0)? != id || flags & 0x8000 == 0 || flags & 0x7840 != 0 || word(bytes, 4)? != 1 {
        return Err(Failure::Mismatched);
    }
    let mut cursor = 12;
    if name(bytes, &mut cursor)? != wanted
        || word(bytes, cursor)? != kind as u16
        || word(bytes, cursor + 2)? != 1
    {
        return Err(Failure::Mismatched);
    }
    cursor += 4;
    if flags & 0x0200 != 0 {
        return Err(Failure::TcpRequired);
    }
    let answers = word(bytes, 6)? as usize;
    let authorities = word(bytes, 8)? as usize;
    let additional = word(bytes, 10)? as usize;
    if answers + authorities + additional > RECORDS {
        return Err(Failure::Capacity);
    }
    let mut records = [None; RECORDS];
    let mut opt = None;
    for (i, slot) in records
        .iter_mut()
        .enumerate()
        .take(answers + authorities + additional)
    {
        let mut peek = cursor;
        name(bytes, &mut peek)?;
        if word(bytes, peek)? == 41 {
            if edns.is_none() || opt.is_some() || i < answers + authorities {
                return Err(Failure::Malformed);
            }
            opt = Some(super::edns::read_opt(bytes, &mut cursor)?);
            continue;
        }
        *slot = Some(read_record(
            bytes,
            &mut cursor,
            i < answers,
            i >= answers && i < answers + authorities,
        )?);
    }
    if cursor != bytes.len() {
        return Err(Failure::Malformed);
    }
    let status = match (&opt, edns) {
        (Some(opt), _) => EdnsStatus::Negotiated(opt.metadata),
        (None, Some(config)) => {
            if config.fallback() == EdnsFallback::RequireEdns {
                return Err(Failure::EdnsRequired);
            }
            if !tcp && bytes.len() > MESSAGE_BYTES {
                return Err(Failure::Capacity);
            }
            EdnsStatus::LegacyResponse
        }
        (None, None) => EdnsStatus::NotRequested,
    };
    let rcode = (flags & 15)
        | opt
            .as_ref()
            .map_or(0, |opt| u16::from(opt.extended_rcode) << 4);
    if rcode > 15 {
        return Err(Failure::ExtendedServer(rcode));
    }
    if rcode != 0 && rcode != 3 {
        return Err(Failure::Server(rcode as u8));
    }
    let mut canonical = wanted;
    let mut minimum = u32::MAX;
    let mut seen = [None; 8];
    for step in 0..seen.len() {
        if seen[..step].contains(&Some(canonical)) {
            return Err(Failure::Malformed);
        }
        seen[step] = Some(canonical);
        let mut target = None;
        for record in records
            .iter()
            .flatten()
            .filter(|r| r.answer && r.owner == canonical && r.kind == 5)
        {
            let mut at = record.start;
            let candidate = name(bytes, &mut at)?;
            if target.is_some_and(|n| n != candidate) {
                return Err(Failure::Malformed);
            }
            target = Some(candidate);
            minimum = minimum.min(record.ttl);
        }
        match target {
            Some(_) if step == seen.len() - 1 => return Err(Failure::Capacity),
            Some(next) => canonical = next,
            None => break,
        }
    }
    let mut addresses = [None; ADDRESSES];
    let mut count = 0;
    for record in records
        .iter()
        .flatten()
        .filter(|r| r.answer && r.owner == canonical && r.kind == kind as u16)
    {
        let data = &bytes[record.start..record.end];
        let value = match kind {
            RecordType::A => Address::V4(super::Ipv4(
                data.try_into().map_err(|_| Failure::Malformed)?,
            )),
            RecordType::Aaaa => Address::V6(data.try_into().map_err(|_| Failure::Malformed)?),
        };
        minimum = minimum.min(record.ttl);
        if !addresses.contains(&Some(value)) {
            if count == ADDRESSES {
                return Err(Failure::Capacity);
            }
            addresses[count] = Some(value);
            count += 1;
        }
    }
    if count != 0 {
        if rcode != 0 {
            return Err(Failure::Malformed);
        }
        return Ok((
            (
                Resolution::Addresses {
                    canonical,
                    addresses,
                },
                minimum,
            ),
            status,
        ));
    }
    // RFC 2308: absent SOA means no negative caching, never a made-up TTL.
    let mut negative_ttl = None;
    for record in records
        .iter()
        .flatten()
        .filter(|r| r.authority && r.kind == 6 && r.owner.is_suffix_of(canonical))
    {
        let value = record.ttl.min(ttl(bytes, record.end - 4)?).min(minimum);
        negative_ttl = Some(negative_ttl.map_or(value, |n: u32| n.min(value)));
    }
    if canonical != wanted && negative_ttl.is_none() {
        return Err(Failure::IncompleteAlias);
    }
    Ok((
        (
            if rcode == 3 {
                Resolution::NameError
            } else {
                Resolution::NoData
            },
            negative_ttl.unwrap_or(0),
        ),
        status,
    ))
}
