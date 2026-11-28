impl VerifiedLock {
    pub fn restore_for_manifest<E>(
        manifest: &[u8],
        bytes: &[u8],
        measure: impl FnMut(&str, Triplet) -> Result<Digest, E>,
    ) -> Result<Self, PrepareError<E>> {
        let manifest = Manifest::decode(manifest).map_err(PrepareError::Format)?;
        let lock = Lock::decode(bytes).map_err(PrepareError::Format)?;
        if manifest.0.requires != lock.0.requires
            || lock.0.releases.iter().any(|release| {
                !manifest
                    .0
                    .releases
                    .iter()
                    .any(|candidate| candidate == release)
            })
        {
            return Err(PrepareError::Format(FormatError::InvalidClosure));
        }
        Self::check(lock, measure)
    }
}
use super::{
    resolve, valid_id, Candidate, Requirement, ResolveError, Version, MAX_CANDIDATES, MAX_EDGES,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MANIFEST: &[u8] = b"ELARA_DEPENDENCY_MANIFEST_V1\n";
const LOCK: &[u8] = b"ELARA_DEPENDENCY_LOCK_V1\n";
const MAX_RECORD: usize = 128 * 1024;
type Triplet = [u32; 3];
type Digest = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub enum FormatError {
    Invalid,
    Budget,
    Resolve(ResolveError),
    InvalidClosure,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError<E> {
    Measure(E),
    Mismatch(String, Triplet),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    id: String,
    min: Triplet,
    before: Triplet,
}

fn version([major, minor, patch]: Triplet) -> Version {
    Version(major, minor, patch)
}

impl Edge {
    fn as_requirement(&self) -> Requirement<'_> {
        Requirement {
            id: &self.id,
            min: version(self.min),
            before: version(self.before),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    id: String,
    version: Triplet,
    sha256: Digest,
    requires: Vec<Edge>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    requires: Vec<Edge>,
    releases: Vec<Release>,
}

fn normalize_edges(edges: &mut [Edge]) -> Result<(), FormatError> {
    edges.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if edges.iter().any(|e| !valid_id(&e.id) || e.min >= e.before)
        || edges.windows(2).any(|p| p[0].id == p[1].id)
    {
        return Err(FormatError::Invalid);
    }
    Ok(())
}

fn decode(bytes: &[u8], magic: &[u8]) -> Result<Graph, FormatError> {
    if bytes.len() > MAX_RECORD {
        return Err(FormatError::Budget);
    }
    let body = bytes.strip_prefix(magic).ok_or(FormatError::Invalid)?;
    let mut graph: Graph = serde_json::from_slice(body).map_err(|_| FormatError::Invalid)?;
    let edges = graph.requires.len()
        + graph
            .releases
            .iter()
            .map(|r| r.requires.len())
            .sum::<usize>();
    if graph.releases.len() > MAX_CANDIDATES || edges > MAX_EDGES {
        return Err(FormatError::Budget);
    }
    normalize_edges(&mut graph.requires)?;
    for r in &mut graph.releases {
        if !valid_id(&r.id) {
            return Err(FormatError::Invalid);
        }
        normalize_edges(&mut r.requires)?;
    }
    graph
        .releases
        .sort_unstable_by(|a, b| (&a.id, a.version).cmp(&(&b.id, b.version)));
    if graph
        .releases
        .windows(2)
        .any(|p| p[0].id == p[1].id && p[0].version == p[1].version)
    {
        return Err(FormatError::Invalid);
    }
    Ok(graph)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Manifest(Graph);

impl Manifest {
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        decode(bytes, MANIFEST).map(Self)
    }

    pub fn resolve_lock(&self) -> Result<Lock, FormatError> {
        let root: Vec<_> = self.0.requires.iter().map(Edge::as_requirement).collect();
        let deps: Vec<Vec<_>> = self
            .0
            .releases
            .iter()
            .map(|r| r.requires.iter().map(Edge::as_requirement).collect())
            .collect();
        let candidates: Vec<_> = self
            .0
            .releases
            .iter()
            .zip(&deps)
            .map(|(r, edges)| Candidate {
                id: &r.id,
                version: version(r.version),
                requires: edges,
            })
            .collect();
        let selected = resolve(&root, &candidates).map_err(FormatError::Resolve)?;
        let releases = self
            .0
            .releases
            .iter()
            .filter(|r| selected.get(r.id.as_str()) == Some(&version(r.version)))
            .cloned()
            .collect();
        Ok(Lock(Graph {
            requires: self.0.requires.clone(),
            releases,
        }))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lock(Graph);

impl Lock {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut bytes = LOCK.to_vec();
        serde_json::to_writer(&mut bytes, &self.0).map_err(|_| FormatError::Invalid)?;
        if bytes.len() > MAX_RECORD {
            return Err(FormatError::Budget);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let lock = Self(decode(bytes, LOCK)?);
        let mut by_id = BTreeMap::new();
        for r in &lock.0.releases {
            if by_id.insert(r.id.as_str(), r).is_some() {
                return Err(FormatError::InvalidClosure);
            }
        }
        let mut active = BTreeSet::new();
        let mut done = BTreeSet::new();
        for e in &lock.0.requires {
            walk(e, &by_id, &mut active, &mut done)?;
        }
        if done.len() != by_id.len() {
            return Err(FormatError::InvalidClosure);
        }
        if lock.encode()? != bytes {
            return Err(FormatError::Invalid);
        }
        Ok(lock)
    }

    pub fn verify<E>(
        &self,
        mut measure: impl FnMut(&str, Triplet) -> Result<Digest, E>,
    ) -> Result<(), VerifyError<E>> {
        for r in &self.0.releases {
            let actual = measure(&r.id, r.version).map_err(VerifyError::Measure)?;
            if actual != r.sha256 {
                return Err(VerifyError::Mismatch(r.id.clone(), r.version));
            }
        }
        Ok(())
    }
}

fn walk<'a>(
    edge: &Edge,
    by_id: &BTreeMap<&str, &'a Release>,
    active: &mut BTreeSet<&'a str>,
    done: &mut BTreeSet<&'a str>,
) -> Result<(), FormatError> {
    let r = by_id
        .get(edge.id.as_str())
        .ok_or(FormatError::InvalidClosure)?;
    if r.version < edge.min || r.version >= edge.before {
        return Err(FormatError::InvalidClosure);
    }
    if done.contains(r.id.as_str()) {
        return Ok(());
    }
    if !active.insert(&r.id) {
        return Err(FormatError::InvalidClosure);
    }
    for e in &r.requires {
        walk(e, by_id, active, done)?;
    }
    active.remove(r.id.as_str());
    done.insert(&r.id);
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
pub enum PrepareError<E> {
    Format(FormatError),
    Verify(VerifyError<E>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DependencyPlan {
    Legacy,
    Locked(VerifiedLock),
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedLock {
    bytes: Vec<u8>,
}

impl VerifiedLock {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn check<E>(
        lock: Lock,
        measure: impl FnMut(&str, Triplet) -> Result<Digest, E>,
    ) -> Result<Self, PrepareError<E>> {
        lock.verify(measure).map_err(PrepareError::Verify)?;
        let bytes = lock.encode().map_err(PrepareError::Format)?;
        Ok(Self { bytes })
    }

    pub fn restore<E>(
        bytes: &[u8],
        measure: impl FnMut(&str, Triplet) -> Result<Digest, E>,
    ) -> Result<Self, PrepareError<E>> {
        let lock = Lock::decode(bytes).map_err(PrepareError::Format)?;
        Self::check(lock, measure)
    }
}

pub fn prepare<E>(
    manifest: Option<&[u8]>,
    measure: impl FnMut(&str, Triplet) -> Result<Digest, E>,
) -> Result<DependencyPlan, PrepareError<E>> {
    let Some(bytes) = manifest else {
        return Ok(DependencyPlan::Legacy);
    };
    let manifest = Manifest::decode(bytes).map_err(PrepareError::Format)?;
    let lock = manifest.resolve_lock().map_err(PrepareError::Format)?;
    let bytes = lock.encode().map_err(PrepareError::Format)?;
    VerifiedLock::restore(&bytes, measure).map(DependencyPlan::Locked)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert_eq, vec};

    fn edge(id: &str, before: u32) -> Edge {
        Edge {
            id: id.into(),
            min: [1, 0, 0],
            before: [before, 0, 0],
        }
    }
    fn release(id: &str, major: u8, requires: Vec<Edge>) -> Release {
        Release {
            id: id.into(),
            version: [u32::from(major), 0, 0],
            sha256: [major; 32],
            requires,
        }
    }
    fn bundle() -> Graph {
        Graph {
            requires: vec![edge("a", 3)],
            releases: vec![
                release("x", 2, vec![]),
                release("a", 1, vec![edge("x", 2)]),
                release("x", 1, vec![]),
                release("unused", 1, vec![]),
            ],
        }
    }
    fn manifest(g: &Graph) -> Result<Manifest, FormatError> {
        let mut bytes = MANIFEST.to_vec();
        serde_json::to_writer(&mut bytes, g).unwrap();
        Manifest::decode(&bytes)
    }
    fn lock() -> Lock {
        manifest(&bundle()).unwrap().resolve_lock().unwrap()
    }

    #[test]
    fn canonical_round_trip_ignores_candidate_order() {
        let bytes = lock().encode().unwrap();
        let mut graph = bundle();
        graph.releases.reverse();
        assert_eq!(
            manifest(&graph)
                .unwrap()
                .resolve_lock()
                .unwrap()
                .encode()
                .unwrap(),
            bytes
        );
        let decoded = Lock::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        let mut seen = Vec::new();
        decoded
            .verify(|id, v| {
                seen.push((id.to_owned(), v));
                Ok::<_, ()>([1; 32])
            })
            .unwrap();
        assert_eq!(seen, [("a".into(), [1, 0, 0]), ("x".into(), [1, 0, 0])]);
    }

    #[test]
    fn rejects_same_version_changed_digest_and_missing_payload() {
        let lock = Lock::decode(&lock().encode().unwrap()).unwrap();
        let hit = lock.verify(|id, _| Ok::<_, ()>([if id == "x" { 9 } else { 1 }; 32]));
        assert_eq!(hit, Err(VerifyError::Mismatch("x".into(), [1, 0, 0])));
        assert_eq!(
            lock.verify(|_, _| Err("missing payload")),
            Err(VerifyError::Measure("missing payload"))
        );
    }

    #[test]
    fn rejects_wrong_version_after_shared_node_was_visited() {
        let mut g = bundle();
        g.requires.push(edge("z", 2));
        g.releases.push(release("z", 1, vec![edge("x", 2)]));
        let mut lock = manifest(&g).unwrap().resolve_lock().unwrap();
        lock.0.releases[2].requires[0].min = [1, 1, 0];
        assert_eq!(
            Lock::decode(&lock.encode().unwrap()),
            Err(FormatError::InvalidClosure)
        );
    }

    #[test]
    fn rejects_missing_extra_duplicate_and_cyclic_lock_nodes() {
        let mut changed = lock();
        changed.0.releases.pop();
        assert_eq!(
            Lock::decode(&changed.encode().unwrap()),
            Err(FormatError::InvalidClosure)
        );
        let mut changed = lock();
        changed.0.releases.push(release("z", 1, vec![]));
        assert_eq!(
            Lock::decode(&changed.encode().unwrap()),
            Err(FormatError::InvalidClosure)
        );
        let mut changed = lock();
        changed.0.releases.push(release("x", 2, vec![]));
        assert_eq!(
            Lock::decode(&changed.encode().unwrap()),
            Err(FormatError::InvalidClosure)
        );
        let mut changed = lock();
        changed.0.releases[1].requires.push(edge("a", 2));
        assert_eq!(
            Lock::decode(&changed.encode().unwrap()),
            Err(FormatError::InvalidClosure)
        );
    }

    #[test]
    fn bounds_wire_bytes_and_rejects_noncanonical_lock() {
        assert_eq!(
            Manifest::decode(&vec![0; MAX_RECORD + 1]),
            Err(FormatError::Budget)
        );
        assert_eq!(
            Manifest::decode(b"ELARA_DEPENDENCY_MANIFEST_V2\n{}"),
            Err(FormatError::Invalid)
        );
        assert_eq!(
            Manifest::decode(
                b"ELARA_DEPENDENCY_MANIFEST_V1\n{\"requires\":[],\"releases\":[],\"extra\":0}"
            ),
            Err(FormatError::Invalid)
        );
        let mut bytes = lock().encode().unwrap();
        bytes.push(b' ');
        assert_eq!(Lock::decode(&bytes), Err(FormatError::Invalid));
    }

    #[test]
    fn resolution_error_is_not_an_empty_lock() {
        let mut g = bundle();
        g.requires.push(edge("missing", 2));
        assert_eq!(
            manifest(&g).unwrap().resolve_lock(),
            Err(FormatError::Resolve(ResolveError::Missing(
                "missing".into()
            )))
        );
    }
    fn wire(graph: &Graph) -> Vec<u8> {
        let mut bytes = MANIFEST.to_vec();
        serde_json::to_writer(&mut bytes, graph).unwrap();
        bytes
    }

    #[test]
    fn absent_manifest_is_explicit_legacy_not_an_empty_lock() {
        assert_eq!(
            prepare(None, |_, _| -> Result<Digest, ()> {
                panic!("legacy must not measure dependencies")
            }),
            Ok(DependencyPlan::Legacy)
        );
        let empty = wire(&Graph {
            requires: vec![],
            releases: vec![],
        });
        let DependencyPlan::Locked(verified) =
            prepare(Some(&empty), |_, _| -> Result<Digest, ()> {
                panic!("empty dependency set must not measure")
            })
            .unwrap()
        else {
            panic!("explicit manifest must stay locked");
        };
        assert_eq!(
            verified.as_bytes(),
            b"ELARA_DEPENDENCY_LOCK_V1\n{\"requires\":[],\"releases\":[]}"
        );
    }

    #[test]
    fn invalid_or_unresolvable_manifest_never_falls_back() {
        assert_eq!(
            prepare(Some(b""), |_, _| -> Result<Digest, ()> {
                panic!("invalid manifest must fail before measuring")
            }),
            Err(PrepareError::Format(FormatError::Invalid))
        );
        let graph = Graph {
            requires: vec![edge("missing", 2)],
            releases: vec![],
        };
        assert_eq!(
            prepare(Some(&wire(&graph)), |_, _| -> Result<Digest, ()> {
                panic!("resolution failure must happen before measuring")
            }),
            Err(PrepareError::Format(FormatError::Resolve(
                ResolveError::Missing("missing".into())
            )))
        );
    }

    #[test]
    fn checked_plan_measures_only_selected_closure() {
        let bytes = wire(&bundle());
        let mut measured = Vec::new();
        let DependencyPlan::Locked(verified) = prepare(Some(&bytes), |id, version| {
            measured.push((id.to_owned(), version));
            Ok::<_, ()>([1; 32])
        })
        .unwrap() else {
            panic!("expected verified lock");
        };
        assert_eq!(measured, [("a".into(), [1, 0, 0]), ("x".into(), [1, 0, 0])]);
        assert_eq!(
            Lock::decode(verified.as_bytes()).unwrap().encode().unwrap(),
            verified.as_bytes()
        );
    }

    #[test]
    fn failure_never_returns_verified_bytes() {
        let bytes = wire(&bundle());
        let mut measured = Vec::new();
        let result = prepare(Some(&bytes), |id, _| {
            measured.push(id.to_owned());
            Ok::<_, ()>([9; 32])
        });
        assert_eq!(
            result,
            Err(PrepareError::Verify(VerifyError::Mismatch(
                "a".into(),
                [1, 0, 0]
            )))
        );
        assert_eq!(measured, ["a"]);
        assert_eq!(
            prepare(Some(&bytes), |_, _| Err("capture failed")),
            Err(PrepareError::Verify(VerifyError::Measure("capture failed")))
        );
    }

    #[test]
    fn restore_keeps_old_selection_and_rechecks_payloads() {
        let bytes = lock().encode().unwrap();
        let mut measured = Vec::new();
        let restored = VerifiedLock::restore(&bytes, |id, version| {
            measured.push((id.to_owned(), version));
            Ok::<_, ()>([1; 32])
        })
        .unwrap();
        assert_eq!(measured, [("a".into(), [1, 0, 0]), ("x".into(), [1, 0, 0])]);
        assert_eq!(restored.as_bytes(), bytes);
        assert_eq!(
            VerifiedLock::restore(&bytes, |_, _| Ok::<_, ()>([9; 32])),
            Err(PrepareError::Verify(VerifyError::Mismatch(
                "a".into(),
                [1, 0, 0]
            )))
        );
        let mut invalid = bytes;
        invalid.push(b' ');
        assert_eq!(
            VerifiedLock::restore(&invalid, |_, _| -> Result<Digest, ()> {
                panic!("invalid lock must fail before measuring")
            }),
            Err(PrepareError::Format(FormatError::Invalid))
        );
    }
}
