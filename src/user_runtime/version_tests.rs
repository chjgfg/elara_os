use super::link_tests::dynamic_elf;
use super::*;
use crate::user_runtime::versions::{elf_hash, VERDEF, VERDEFNUM, VERNEED, VERNEEDNUM, VERSYM};
use std::format;

fn tag(b: &mut [u8], tag: u64, value: u64) {
    let at = (0x2000..0x2200)
        .step_by(16)
        .find(|at| {
            let t = u64::from_le_bytes(b[*at..*at + 8].try_into().unwrap());
            t == tag || t == 0
        })
        .unwrap();
    put(b, at, tag, 8);
    put(b, at + 8, value, 8);
}
fn string(b: &mut [u8], s: &str) -> u64 {
    let at = (0x2000..0x2200)
        .step_by(16)
        .find(|at| u64::from_le_bytes(b[*at..*at + 8].try_into().unwrap()) == 10)
        .unwrap();
    let n = u64::from_le_bytes(b[at + 8..at + 16].try_into().unwrap()) as usize;
    b[0x2800 + n..0x2800 + n + s.len()].copy_from_slice(s.as_bytes());
    b[0x2800 + n + s.len()] = 0;
    put(b, at + 8, (n + s.len() + 1) as u64, 8);
    n as u64
}
fn versioned(
    needed: &[&str],
    defined: bool,
    defs: &[(&str, u16)],
    need: Option<(&str, &str, bool)>,
    symbols: &[u16],
) -> Vec<u8> {
    let mut b = dynamic_elf(needed, defined);
    let n = u64::from_le_bytes(
        b[0x2078 + needed.len() * 16..0x2080 + needed.len() * 16]
            .try_into()
            .unwrap(),
    ) as usize;
    b.copy_within(0x2200..0x2200 + n, 0x2800);
    tag(&mut b, 5, 0x2800);
    put(&mut b, 208, 512, 8);
    put(&mut b, 216, 512, 8);
    tag(&mut b, VERSYM, 0x2780);
    for (i, v) in symbols.iter().enumerate() {
        put(&mut b, 0x2780 + i * 2, *v as u64, 2);
    }
    if !defs.is_empty() {
        tag(&mut b, VERDEF, 0x2400);
        tag(&mut b, VERDEFNUM, defs.len() as u64);
        for (i, (s, index)) in defs.iter().enumerate() {
            let name = string(&mut b, s);
            let at = 0x2400 + i * 28;
            for (p, v, w) in [
                (0, 1, 2),
                (2, u64::from(*index == 1), 2),
                (4, *index as u64, 2),
                (6, 1, 2),
                (8, elf_hash(s) as u64, 4),
                (12, 20, 4),
                (16, if i + 1 < defs.len() { 28 } else { 0 }, 4),
                (20, name, 4),
            ] {
                put(&mut b, at + p, v, w);
            }
        }
    }
    if let Some((file, version, weak)) = need {
        tag(&mut b, VERNEED, 0x2600);
        tag(&mut b, VERNEEDNUM, 1);
        let file = string(&mut b, file);
        let name = string(&mut b, version);
        for (p, v, w) in [
            (0, 1, 2),
            (2, 1, 2),
            (4, file, 4),
            (8, 16, 4),
            (16, elf_hash(version) as u64, 4),
            (20, if weak { 2 } else { 0 }, 2),
            (22, 2, 2),
            (24, name, 4),
        ] {
            put(&mut b, 0x2600 + p, v, w);
        }
    }
    b
}
fn set<'a>(main: &'a [u8], libraries: &[(&'a str, &'a [u8])]) -> ExecutableSet<'a> {
    let mut set = ExecutableSet::single(main);
    for (i, (name, bytes)) in libraries.iter().enumerate() {
        set.libraries[i] = Some(Library { name, bytes });
    }
    set
}
fn relocated(r: &mut TestRuntime, p: Boot) -> u64 {
    let mut b = [0; 8];
    r.read_user(p.pid, USER_BASE + 0x2c00, &mut b).unwrap();
    u64::from_le_bytes(b)
}
fn dual_library() -> Vec<u8> {
    let mut b = versioned(
        &[],
        true,
        &[("liba.so", 1), ("ELARA_1", 2), ("ELARA_2", 3)],
        None,
        &[0, 0x8002, 3],
    );
    b.copy_within(0x2298..0x22b0, 0x22b0);
    put(&mut b, 0x22b8, 0x3108, 8);
    put(&mut b, 0x2304, 3, 4);
    b
}
#[test]
fn explicit_versions_choose_old_hidden_or_new_default_and_unversioned_chooses_default() {
    let lib = dual_library();
    for (version, expected) in [
        (Some("ELARA_1"), 0x3100),
        (Some("ELARA_2"), 0x3108),
        (None, 0x3108),
    ] {
        let main = if let Some(v) = version {
            versioned(
                &["liba.so"],
                false,
                &[],
                Some(("liba.so", v, false)),
                &[0, 2],
            )
        } else {
            dynamic_elf(&["liba.so"], false)
        };
        let mut r = runtime();
        let p = r
            .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .unwrap();
        assert_eq!(
            relocated(&mut r, p),
            USER_BASE + 0x10_0000 + expected,
            "selected wrong symbol version"
        );
        r.exit(p.pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        assert_eq!(r.stats().physical.free, 128);
    }
}
#[test]
fn a_hidden_version_is_not_an_unversioned_default_but_remains_locally_usable() {
    let main = dynamic_elf(&["liba.so"], false);
    let lib = versioned(&[], true, &[("ELARA_1", 2)], None, &[0, 0x8002]);
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .is_err(),
        "hidden version leaked into default lookup"
    );
    assert_eq!(r.stats(), before);
    let p = r.spawn(&lib, Spawn::default()).unwrap();
    assert_eq!(relocated(&mut r, p), USER_BASE + 0x3100);
}
#[test]
fn mandatory_versions_are_checked_without_relocations_and_on_the_named_provider() {
    let mut main = versioned(
        &["liba.so", "libb.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_1", false)),
        &[0, 2],
    );
    tag(&mut main, 8, 0);
    let a = versioned(&[], true, &[("ELARA_2", 2)], None, &[0, 2]);
    let b = versioned(&[], true, &[("ELARA_1", 2)], None, &[0, 2]);
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn_set(
            &set(&main, &[("liba.so", &a), ("libb.so", &b)]),
            Spawn::default()
        )
        .is_err(),
        "missing provider version was ignored"
    );
    assert_eq!(r.stats(), before);
}
#[test]
fn versioned_requests_never_fall_back_to_an_unversioned_definition() {
    let main = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_1", true)),
        &[0, 2],
    );
    let lib = dynamic_elf(&[], true);
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .is_err(),
        "unversioned compatibility bypass"
    );
    assert_eq!(r.stats(), before);
}
#[test]
fn missing_weak_versions_and_weak_symbols_resolve_zero_but_strong_symbols_still_fail() {
    let mut main = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_1", true)),
        &[0, 2],
    );
    let lib = versioned(&[], true, &[("ELARA_2", 2)], None, &[0, 2]);
    let mut r = runtime();
    let before = r.stats();
    assert!(r
        .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
        .is_err());
    assert_eq!(r.stats(), before);
    main[0x229c] = 0x21;
    let p = r
        .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
        .unwrap();
    assert_eq!(relocated(&mut r, p), 0);
}
#[test]
fn version_names_are_compared_after_hashes_and_an_unrelated_version_is_skipped() {
    assert_eq!(elf_hash("ELARA_Ax"), elf_hash("ELARA_Bh"));
    let mut main = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_Ax", false)),
        &[0, 2],
    );
    tag(&mut main, 8, 0); // Isolate the named-provider check from symbol lookup.
    let lib = versioned(&[], true, &[("ELARA_Bh", 2)], None, &[0, 2]);
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .is_err(),
        "hash collision satisfied a different version name"
    );
    assert_eq!(r.stats(), before);
    let mut lib = dual_library();
    lib[0x229c] = 0x16;
    put(&mut lib, 0x22a0, 0, 8);
    tag(&mut lib, 8, 0); // This fixture exports TLS; it has no object relocation.
    let main = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_2", false)),
        &[0, 2],
    );
    let p = r
        .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
        .unwrap();
    assert_eq!(relocated(&mut r, p), USER_BASE + 0x10_3108);
}
#[test]
fn local_version_indices_cannot_be_exported_or_preempted() {
    let main = versioned(&["liba.so"], true, &[], None, &[0, 0]);
    let lib = dynamic_elf(&[], true);
    let mut r = runtime();
    let p = r
        .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
        .unwrap();
    assert_eq!(relocated(&mut r, p), USER_BASE + 0x3100);
    let main = dynamic_elf(&["liba.so"], false);
    let lib = versioned(&[], true, &[], None, &[0, 0]);
    let before = r.stats();
    assert!(
        r.spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .is_err(),
        "local version escaped its image"
    );
    assert_eq!(r.stats(), before);
}
#[test]
fn versioned_tls_keeps_the_resolved_module_and_static_offset() {
    let mut lib = versioned(&[], true, &[("ELARA_1", 2)], None, &[0, 2]);
    lib[0x229c] = 0x16;
    put(&mut lib, 0x22a0, 0, 8);
    tag(&mut lib, 8, 0);
    for (kind, expected) in [(16, 2), (17, 0), (18, (-32i64) as u64)] {
        let mut main = versioned(
            &["liba.so"],
            false,
            &[],
            Some(("liba.so", "ELARA_1", false)),
            &[0, 2],
        );
        main[0x229c] = 0x16;
        put(&mut main, 0x2388, (1u64 << 32) | kind, 8);
        let mut r = runtime();
        let p = r
            .spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .unwrap();
        assert_eq!(relocated(&mut r, p), expected);
    }
}
#[test]
fn malformed_version_metadata_fails_before_any_process_or_page_is_published() {
    let mut r = runtime();
    let before = r.stats();
    let valid = versioned(&[], true, &[("liba.so", 1), ("ELARA_1", 2)], None, &[0, 2]);
    assert!(Image::parse(&valid).is_ok());
    for (offset, value, width) in [
        (0x2400, 2, 2),
        (0x2402, 8, 2),
        (0x2404, 2, 2),
        (0x2406, 0, 2),
        (0x2408, 0, 4),
        (0x240c, 4, 4),
        (0x2410, 0, 4),
        (0x2410, 4, 4),
        (0x2410, 29, 4),
        (0x2418, 8, 4),
        (0x241c + 4, 1, 2),
        (0x241c + 4, 0x8002, 2),
        (0x241c + 16, 28, 4),
        (0x241c + 20, 0, 4),
        (0x2782, 3, 2),
        (0x2782, 0x8001, 2),
        (0x229e, 0, 2),
    ] {
        let mut b = valid.clone();
        put(&mut b, offset, value, width);
        assert!(
            r.spawn(&b, Spawn::default()).is_err(),
            "accepted malformed version field {offset:x}={value:x}"
        );
        assert_eq!(r.stats(), before);
    }
    for (key, value) in [
        (VERDEFNUM, 0),
        (VERDEFNUM, 33),
        (VERDEF, 0x3ff8),
        (VERDEF, u64::MAX),
        (VERDEF, 0x2401),
        (VERSYM, 0x3fff),
    ] {
        let mut b = valid.clone();
        tag(&mut b, key, value);
        assert!(
            r.spawn(&b, Spawn::default()).is_err(),
            "accepted malformed version tag {key:x}"
        );
        assert_eq!(r.stats(), before);
    }
}
#[test]
fn requirement_chains_flags_hashes_file_authority_and_symbol_ownership_are_validated() {
    let valid = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_1", false)),
        &[0, 2],
    );
    assert!(Image::parse(&valid).is_ok());
    let mut foreign = valid.clone();
    let file = string(&mut foreign, "libx.so");
    put(&mut foreign, 0x2604, file, 4);
    assert!(
        Image::parse(&foreign).is_err(),
        "requirement escaped DT_NEEDED authority"
    );
    for (at, value, width) in [
        (0x2600, 2, 2),
        (0x2602, 0, 2),
        (0x2602, 2, 2),
        (0x2604, 1, 4),
        (0x2608, 4, 4),
        (0x260c, 32, 4),
        (0x2610, 0, 4),
        (0x2614, 1, 2),
        (0x2616, 1, 2),
        (0x2618, 0, 4),
        (0x261c, 16, 4),
        (0x229e, 1, 2),
    ] {
        let mut b = valid.clone();
        put(&mut b, at, value, width);
        assert!(
            Image::parse(&b).is_err(),
            "accepted malformed requirement {at:x}={value:x}"
        );
    }
    for (key, value) in [
        (VERNEEDNUM, 2),
        (VERNEEDNUM, 33),
        (VERNEED, 0x3ff8),
        (VERSYM, 0x3ffe),
    ] {
        let mut b = valid.clone();
        tag(&mut b, key, value);
        assert!(
            Image::parse(&b).is_err(),
            "accepted requirement tag {key:x}"
        );
    }
}

#[test]
fn duplicate_indices_and_partial_table_tag_pairs_fail_closed() {
    let duplicate = versioned(&[], true, &[("ELARA_1", 2), ("ELARA_2", 2)], None, &[0, 2]);
    assert!(
        Image::parse(&duplicate).is_err(),
        "duplicate version index was accepted"
    );
    let valid = versioned(&[], true, &[("ELARA_1", 2)], None, &[0, 2]);
    for key in [VERSYM, VERDEF, VERDEFNUM] {
        let mut b = valid.clone();
        // Replace one present tag with the valid, otherwise absent DT_DEBUG.
        let at = (0x2000..0x2200)
            .step_by(16)
            .find(|at| u64::from_le_bytes(b[*at..*at + 8].try_into().unwrap()) == key)
            .unwrap();
        put(&mut b, at, 21, 8);
        put(&mut b, at + 8, 0, 8);
        assert!(
            Image::parse(&b).is_err(),
            "accepted partial version tag set"
        );
    }
}

#[test]
fn version_capacity_is_bounded_and_inherited_names_do_not_replace_an_exact_version() {
    let names: Vec<String> = (0..33).map(|i| format!("ELARA_{i}")).collect();
    let defs: Vec<(&str, u16)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i as u16 + 2))
        .collect();
    let max = versioned(&[], true, &defs[..32], None, &[0, 2]);
    assert!(Image::parse(&max).is_ok());
    let too_many = versioned(&[], true, &defs, None, &[0, 2]);
    assert!(Image::parse(&too_many).is_err());
    let mut lib = versioned(&[], true, &[("ELARA_CHILD", 2)], None, &[0, 2]);
    let parent = string(&mut lib, "ELARA_PARENT");
    put(&mut lib, 0x2406, 2, 2);
    put(&mut lib, 0x2418, 8, 4);
    put(&mut lib, 0x241c, parent, 4);
    assert!(Image::parse(&lib).is_ok());
    let main = versioned(
        &["liba.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_PARENT", false)),
        &[0, 2],
    );
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn_set(&set(&main, &[("liba.so", &lib)]), Spawn::default())
            .is_err(),
        "inheritance substituted a different version"
    );
    assert_eq!(r.stats(), before);
}

#[test]
fn lld_style_contiguous_need_headers_with_separate_auxiliaries_are_supported() {
    let mut main = versioned(
        &["liba.so", "libb.so"],
        false,
        &[],
        Some(("liba.so", "ELARA_1", false)),
        &[0, 2],
    );
    let file_a = string(&mut main, "liba.so");
    let file_b = string(&mut main, "libb.so");
    let version_a = string(&mut main, "ELARA_1");
    let version_b = string(&mut main, "ELARA_2");
    main[0x2600..0x2640].fill(0);
    tag(&mut main, VERNEEDNUM, 2);
    for (at, file, name, index, version, next) in [
        (0x2600, file_a, version_a, 2, "ELARA_1", 16),
        (0x2610, file_b, version_b, 3, "ELARA_2", 0),
    ] {
        for (p, v, w) in [
            (0, 1, 2),
            (2, 1, 2),
            (4, file, 4),
            (8, 32, 4),
            (12, next, 4),
            (32, elf_hash(version) as u64, 4),
            (38, index, 2),
            (40, name, 4),
        ] {
            put(&mut main, at + p, v, w);
        }
    }
    let a = versioned(&[], true, &[("ELARA_1", 2)], None, &[0, 2]);
    let b = versioned(&[], true, &[("ELARA_2", 2)], None, &[0, 2]);
    let mut r = runtime();
    let p = r
        .spawn_set(
            &set(&main, &[("liba.so", &a), ("libb.so", &b)]),
            Spawn::default(),
        )
        .unwrap();
    assert_eq!(relocated(&mut r, p), USER_BASE + 0x10_3100);
}

#[test]
fn distinct_version_records_must_not_alias_the_same_auxiliary_bytes() {
    let mut b = versioned(&[], true, &[("ELARA_1", 2), ("ELARA_1", 3)], None, &[0, 2]);
    let name = string(&mut b, "ELARA_1");
    b[0x2400..0x2440].fill(0);
    for (at, index, offset, next) in [(0x2400, 2, 40, 20), (0x2414, 3, 20, 0)] {
        for (p, v, w) in [
            (0, 1, 2),
            (4, index, 2),
            (6, 1, 2),
            (8, elf_hash("ELARA_1") as u64, 4),
            (12, offset, 4),
            (16, next, 4),
        ] {
            put(&mut b, at + p, v, w);
        }
    }
    put(&mut b, 0x2428, name, 4);
    assert!(
        Image::parse(&b).is_err(),
        "aliased version records were accepted"
    );
}

#[test]
fn all_32_indices_and_64_auxiliaries_fit_but_the_65th_auxiliary_is_rejected() {
    let names: Vec<String> = (0..32).map(|i| format!("ELARA_{i}")).collect();
    let defs: Vec<(&str, u16)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i as u16 + 2))
        .collect();
    for extra in [false, true] {
        let mut b = versioned(&[], true, &defs, None, &[0, 2]);
        b[0x2400..0x2780].fill(0);
        let parent = string(&mut b, "PARENT");
        let mut aux = 0x3200;
        for (i, (name, index)) in defs.iter().enumerate() {
            let at = 0x2400 + i * 20;
            let name_offset = string(&mut b, name);
            let count = if extra && i == 0 { 3 } else { 2 };
            for (p, v, w) in [
                (0, 1, 2),
                (4, *index as u64, 2),
                (6, count as u64, 2),
                (8, elf_hash(name) as u64, 4),
                (12, (aux - at) as u64, 4),
                (16, if i + 1 < 32 { 20 } else { 0 }, 4),
            ] {
                put(&mut b, at + p, v, w);
            }
            for j in 0..count {
                put(&mut b, aux, if j == 0 { name_offset } else { parent }, 4);
                put(&mut b, aux + 4, if j + 1 < count { 8 } else { 0 }, 4);
                aux += 8;
            }
        }
        assert_eq!(
            Image::parse(&b).is_ok(),
            !extra,
            "auxiliary budget did not match declared capacity"
        );
    }
}
