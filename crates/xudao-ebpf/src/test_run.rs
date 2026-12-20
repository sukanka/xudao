//! Ignored kernel harness for the TC ingress classifier.
//!
//! This runs the real `xudao_classify` program through Aya's
//! `SchedClassifier::test_run` (`BPF_PROG_TEST_RUN`). It needs `CAP_BPF` and
//! `CAP_NET_ADMIN`, a kernel with BTF, and an object built by
//! `cargo xtask ebpf build`. Host-only parser coverage lives in `parser` and
//! runs on every `cargo test`.
//!
//! No rule generation is published, so a well-formed frame reaches the rule
//! lookup and punts with `STAT_PUNT_NO_GENERATION`; malformed and pre-rule
//! frames must punt with their own counter. Every invocation must return
//! `TC_ACT_OK`.

use std::path::PathBuf;

use aya::Ebpf;
use aya::EbpfLoader;
use aya::maps::{Array, MapData, PerCpuArray};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};

use crate::abi::{
    MAP_STATE, MAP_STATS, STAT_PUNT_DISABLED, STAT_PUNT_NO_GENERATION, STATS_MAX_ENTRIES,
};
use crate::test_frame::{Outcome, focused_cases};

/// `TC_ACT_OK` from the Linux UAPI.
const TC_ACT_OK: u32 = 0;

#[test]
#[ignore = "requires CAP_BPF/CAP_NET_ADMIN, BTF, and a built embedded object; run in a disposable netns"]
fn classifier_test_run_returns_tc_act_ok_and_punts_every_focused_frame() {
    let (bpf, mut state, stats) = load();
    let program = classifier(&bpf);
    state
        .set(0, &1u32, 0)
        .expect("enable the fast-path generation");

    for case in focused_cases() {
        let expected = match case.outcome {
            Outcome::Punt(punt) => punt.stat_index(),
            // No rule generation is published, so a parsed frame punts here.
            Outcome::Packet(_) => STAT_PUNT_NO_GENERATION,
        };
        assert_run(program, &stats, &case.frame, expected, case.name);
    }

    state.set(0, &0u32, 0).expect("disable the fast path");
    let frame = focused_cases().remove(0).frame;
    assert_run(
        program,
        &stats,
        &frame,
        STAT_PUNT_DISABLED,
        "disabled generation",
    );
}

#[test]
#[ignore = "requires CAP_BPF/CAP_NET_ADMIN, BTF, and a built embedded object; run in a disposable netns"]
fn classifier_test_run_accepts_bounded_arbitrary_frames() {
    let (bpf, mut state, stats) = load();
    let program = classifier(&bpf);
    state
        .set(0, &1u32, 0)
        .expect("enable the fast-path generation");

    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..256 {
        // The kernel rejects frames shorter than an Ethernet header before the
        // classifier runs; host tests cover the sub-14-byte truncations.
        let len = 14 + (next() as usize % 147);
        let frame = (0..len).map(|_| next() as u8).collect::<Vec<_>>();
        assert_one_counter_bump(program, &stats, &frame);
    }
}

fn load() -> (Ebpf, Array<MapData, u32>, PerCpuArray<MapData, u64>) {
    let object = std::fs::read(object_path()).unwrap_or_else(|error| {
        panic!(
            "cannot read the eBPF object: {error}; run `cargo xtask ebpf build` \
             or set XUDAO_EBPF_OBJECT"
        )
    });
    let mut bpf = EbpfLoader::new()
        .load(&object)
        .expect("load the embedded classifier object");
    let state = bpf
        .take_map(MAP_STATE)
        .expect("state map")
        .try_into()
        .expect("state map type");
    let stats = bpf
        .take_map(MAP_STATS)
        .expect("stats map")
        .try_into()
        .expect("stats map type");
    {
        let program: &mut SchedClassifier = bpf
            .program_mut("xudao_classify")
            .expect("classifier program")
            .try_into()
            .expect("TC classifier program");
        program.load().expect("load the classifier program");
    }
    (bpf, state, stats)
}

fn classifier(bpf: &Ebpf) -> &SchedClassifier {
    bpf.program("xudao_classify")
        .expect("classifier program")
        .try_into()
        .expect("TC classifier program")
}

fn object_path() -> PathBuf {
    match std::env::var_os("XUDAO_EBPF_OBJECT") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ebpf/xudao-ebpf.o"),
    }
}

fn assert_run(
    program: &SchedClassifier,
    stats: &PerCpuArray<MapData, u64>,
    frame: &[u8],
    expected: u32,
    name: &str,
) {
    let before = counters(stats);
    let result = program
        .test_run(TestRunOptions {
            data_in: Some(frame),
            ..Default::default()
        })
        .unwrap_or_else(|error| panic!("{name}: BPF_PROG_TEST_RUN failed: {error}"));
    let after = counters(stats);

    assert_eq!(
        result.return_value, TC_ACT_OK,
        "{name} returned {} instead of TC_ACT_OK",
        result.return_value
    );
    for index in 0..STATS_MAX_ENTRIES as usize {
        let delta = after[index].saturating_sub(before[index]);
        let want = u64::from(index as u32 == expected);
        assert_eq!(
            delta, want,
            "{name}: counter {index} delta was {delta}, expected {want}"
        );
    }
}

fn assert_one_counter_bump(
    program: &SchedClassifier,
    stats: &PerCpuArray<MapData, u64>,
    frame: &[u8],
) {
    let before = counters(stats);
    let result = program
        .test_run(TestRunOptions {
            data_in: Some(frame),
            ..Default::default()
        })
        .expect("BPF_PROG_TEST_RUN");
    let after = counters(stats);

    assert_eq!(result.return_value, TC_ACT_OK);
    let total: u64 = after
        .iter()
        .zip(before.iter())
        .map(|(after, before)| after.saturating_sub(*before))
        .sum();
    assert_eq!(total, 1, "frame should bump exactly one punt counter");
}

fn counters(stats: &PerCpuArray<MapData, u64>) -> [u64; STATS_MAX_ENTRIES as usize] {
    let mut totals = [0u64; STATS_MAX_ENTRIES as usize];
    for index in 0..STATS_MAX_ENTRIES {
        let values = stats.get(&index, 0).expect("read a per-CPU counter");
        totals[index as usize] = values.iter().copied().fold(0u64, u64::saturating_add);
    }
    totals
}
