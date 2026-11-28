//! Resolves only candidates carried by one application bundle.
use std::collections::BTreeMap;

const MAX_CANDIDATES: usize = 128;
const MAX_EDGES: usize = 512;
const MAX_STEPS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

#[derive(Clone, Copy)]
pub struct Requirement<'a> {
    pub id: &'a str,
    pub min: Version,
    pub before: Version,
}

pub struct Candidate<'a> {
    pub id: &'a str,
    pub version: Version,
    pub requires: &'a [Requirement<'a>],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ResolveError {
    InvalidInput,
    Duplicate(String, Version),
    Missing(String),
    Conflict(String),
    Cycle(String),
    Budget,
}

type Selection<'a> = BTreeMap<&'a str, &'a Candidate<'a>>;
type Index<'a> = BTreeMap<&'a str, BTreeMap<Version, &'a Candidate<'a>>>;

fn valid_id(id: &str) -> bool {
    id.len() <= 48
        && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn tick(steps: &mut usize) -> Result<(), ResolveError> {
    *steps = steps.checked_sub(1).ok_or(ResolveError::Budget)?;
    Ok(())
}

fn visit<'a>(
    id: &'a str,
    chosen: &Selection<'a>,
    marks: &mut BTreeMap<&'a str, bool>,
    steps: &mut usize,
) -> Result<(), ResolveError> {
    tick(steps)?;
    match marks.get(id) {
        Some(true) => return Ok(()),
        Some(false) => return Err(ResolveError::Cycle(id.to_owned())),
        None => {}
    }
    marks.insert(id, false);
    for req in chosen[id].requires {
        visit(req.id, chosen, marks, steps)?;
    }
    marks.insert(id, true);
    Ok(())
}

fn search<'a>(
    root: &[Requirement<'a>],
    index: &Index<'a>,
    chosen: &mut Selection<'a>,
    steps: &mut usize,
) -> Result<(), ResolveError> {
    let mut ranges = BTreeMap::new();
    for req in root.iter().chain(chosen.values().flat_map(|c| c.requires)) {
        tick(steps)?;
        let (min, before) = ranges.entry(req.id).or_insert((req.min, req.before));
        *min = (*min).max(req.min);
        *before = (*before).min(req.before);
    }
    let mut next = None;
    for (id, (min, before)) in ranges {
        tick(steps)?;
        if min >= before {
            return Err(ResolveError::Conflict(id.to_owned()));
        }
        if let Some(candidate) = chosen.get(id) {
            if candidate.version < min || candidate.version >= before {
                return Err(ResolveError::Conflict(id.to_owned()));
            }
        } else if next.is_none() {
            next = Some((id, min, before));
        }
    }
    let Some((id, min, before)) = next else {
        let mut marks = BTreeMap::new();
        for &id in chosen.keys() {
            visit(id, chosen, &mut marks, steps)?;
        }
        return Ok(());
    };
    let versions = index
        .get(id)
        .ok_or_else(|| ResolveError::Missing(id.to_owned()))?;
    let mut first = None;
    for (_, &candidate) in versions.range(min..before).rev() {
        tick(steps)?;
        chosen.insert(id, candidate);
        match search(root, index, chosen, steps) {
            Ok(()) => return Ok(()),
            Err(ResolveError::Budget) => return Err(ResolveError::Budget),
            Err(error) => {
                first.get_or_insert(error);
            }
        }
        chosen.remove(id);
    }
    Err(first.unwrap_or_else(|| ResolveError::Conflict(id.to_owned())))
}

pub fn resolve<'a>(
    root: &[Requirement<'a>],
    candidates: &'a [Candidate<'a>],
) -> Result<BTreeMap<&'a str, Version>, ResolveError> {
    if candidates.len() > MAX_CANDIDATES {
        return Err(ResolveError::Budget);
    }
    let mut edges = root.len();
    for c in candidates {
        edges = edges.saturating_add(c.requires.len());
    }
    if edges > MAX_EDGES {
        return Err(ResolveError::Budget);
    }
    for req in root
        .iter()
        .chain(candidates.iter().flat_map(|c| c.requires))
    {
        if !valid_id(req.id) || req.min >= req.before {
            return Err(ResolveError::InvalidInput);
        }
    }
    let mut index = Index::new();
    for c in candidates {
        if !valid_id(c.id) {
            return Err(ResolveError::InvalidInput);
        }
        if index
            .entry(c.id)
            .or_default()
            .insert(c.version, c)
            .is_some()
        {
            return Err(ResolveError::Duplicate(c.id.to_owned(), c.version));
        }
    }
    let mut chosen = Selection::new();
    let mut steps = MAX_STEPS;
    search(root, &index, &mut chosen, &mut steps)?;
    Ok(chosen.into_iter().map(|(id, c)| (id, c.version)).collect())
}
pub(super) mod format;
