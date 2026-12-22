//! Linux `BPF_PROG_TEST_RUN` coverage for both embedded TC classifiers.
//! Build and verify the generic and `--gki` objects before enabling `kernel-test`.

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, ArrayOfMaps, MapData, PerCpuArray};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};

use crate::abi::{
    ACTION_DIRECT, ACTION_DIRECT_TCP4, ACTION_PROXY_UDP4, AddrV4, AddrV6, DIRECT_MARK,
    MAP_RULES_V4, MAP_RULES_V6, MAP_STATE, MAP_STATS, MAX_RULES_HARD, PROXY_UDP4_MARK, RuleValue,
    STAT_DIRECT_V4, STAT_DIRECT_V6, STAT_PROXY_UDP4_REQUEST, STAT_PUNT_DISABLED,
    STAT_PUNT_GENERATION_MISMATCH, STAT_PUNT_NO_GENERATION, STAT_PUNT_NO_RULE_V6,
    STAT_PUNT_OTHER_PROTO, STAT_PUNT_PROXY_INELIGIBLE, STAT_PUNT_RULE, STATS_MAX_ENTRIES,
    generation_slot,
};
use crate::parser::{Address, Packet, parse_before_rules};
use crate::test_frame::{Outcome, focused_cases, view};

const OBJECTS: [(&str, &[u8]); 2] = [
    (
        "linux",
        aya::include_bytes_aligned!("../../../target/ebpf/xudao-ebpf.o"),
    ),
    (
        "gki",
        aya::include_bytes_aligned!("../../../target/ebpf/xudao-ebpf-gki.o"),
    ),
];
const TC_ACT_OK: u32 = 0;
const BPF_F_NO_PREALLOC: u32 = 1;
const EXISTING_MARK: u32 = 0x1234_5600;
const ETH_LEN: usize = 14;
const IPV4_DST: std::ops::Range<usize> = ETH_LEN + 16..ETH_LEN + 20;
const IPV6_DST: std::ops::Range<usize> = ETH_LEN + 24..ETH_LEN + 40;

#[test]
#[ignore = "requires CAP_BPF/CAP_NET_ADMIN and BTF in a disposable netns"]
fn classifier_test_run_returns_tc_act_ok_and_punts_every_focused_frame() {
    let cases = focused_cases();
    let fixture = |select: fn(Packet) -> bool| {
        cases
            .iter()
            .find_map(|case| match case.outcome {
                Outcome::Packet(packet) if select(packet) => Some(&case.frame),
                _ => None,
            })
            .expect("required packet in focused corpus")
    };
    let tcp = fixture(|p| p.ordinary_v4 && !p.is_udp && p.dst_port == 8080);
    let other_tcp = fixture(|p| p.ordinary_v4 && !p.is_udp && p.dst_port != 8080);
    let udp = fixture(|p| p.ordinary_v4 && p.is_udp);
    let v6 = fixture(|p| matches!(p.address, Address::V6(_)));
    let dst_v6 = v6[IPV6_DST].try_into().expect("IPv6 destination");

    let check_corpus = |tc: &Classifier<'_>, on_packet: fn(Address) -> u32| {
        for case in &cases {
            let stat = match case.outcome {
                Outcome::Punt(punt) => punt.stat_index(),
                Outcome::Packet(packet) => on_packet(packet.address),
            };
            tc.check(case.name, &case.frame, 0, stat);
        }
    };
    for_each_classifier(|tc| {
        tc.check("disabled", tcp, 0, STAT_PUNT_DISABLED);
        tc.activate(1);
        check_corpus(tc, |_| STAT_PUNT_NO_GENERATION);

        tc.publish_direct();
        check_corpus(tc, direct_stat);
        tc.check(
            "premarked DIRECT",
            tcp,
            EXISTING_MARK,
            STAT_PUNT_OTHER_PROTO,
        );

        // A more specific proxy prefix takes precedence even for ineligible TCP.
        let proxy = [198, 51, 100, 7];
        tc.publish(
            3,
            &[
                (Key::new(32, proxy), ACTION_PROXY_UDP4, 0),
                (Key::new(0, [0; 4]), ACTION_DIRECT_TCP4, 8080),
            ],
            &[(Key::new(128, dst_v6), ACTION_DIRECT, 0)],
        );
        tc.check("matching TCP port", tcp, 0, STAT_DIRECT_V4);
        tc.check("other TCP port", other_tcp, 0, STAT_PUNT_RULE);
        let mut same_port = udp.clone();
        same_port[IPV4_DST.end + 2..IPV4_DST.end + 4].copy_from_slice(&8080u16.to_be_bytes());
        tc.check("same port UDP", &same_port, 0, STAT_PUNT_RULE);
        let mut proxied = udp.clone();
        proxied[IPV4_DST].copy_from_slice(&proxy);
        tc.check("UDP proxy", &proxied, 0, STAT_PROXY_UDP4_REQUEST);
        tc.check(
            "premarked proxy",
            &proxied,
            EXISTING_MARK,
            STAT_PUNT_OTHER_PROTO,
        );
        let mut ineligible = tcp.clone();
        ineligible[IPV4_DST].copy_from_slice(&proxy);
        tc.check(
            "TCP under proxy prefix",
            &ineligible,
            0,
            STAT_PUNT_PROXY_INELIGIBLE,
        );

        tc.check("IPv6 exact match", v6, 0, STAT_DIRECT_V6);
        let mut miss = v6.clone();
        miss[IPV6_DST.end - 1] ^= 1;
        tc.check("IPv6 miss", &miss, 0, STAT_PUNT_NO_RULE_V6);

        // Slot zero still contains generation 2. Matching the slot alone is insufficient.
        tc.activate(4);
        tc.check("stale IPv4", tcp, 0, STAT_PUNT_GENERATION_MISMATCH);
        tc.check("stale IPv6", v6, 0, STAT_PUNT_GENERATION_MISMATCH);
    });
}

#[test]
#[ignore = "requires CAP_BPF/CAP_NET_ADMIN and BTF in a disposable netns"]
fn classifier_test_run_accepts_bounded_arbitrary_frames() {
    for_each_classifier(|tc| {
        tc.publish_direct();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        for case in focused_cases() {
            let Outcome::Packet(packet) = case.outcome else {
                continue;
            };
            // Preserve Ethernet and leave enough L3 bytes for kernel skb setup.
            let l4 = ETH_LEN
                + match packet.address {
                    Address::V4(_) => usize::from(case.frame[ETH_LEN] & 0x0f) * 4,
                    Address::V6(_) => 40,
                };
            for i in 0..64 {
                let mut frame = case.frame.clone();
                let start = if i % 4 == 0 { ETH_LEN } else { l4 };
                let index = start + next() % (frame.len() - start);
                match i % 4 {
                    1 => frame.truncate(index),
                    2 => frame[index..].fill_with(|| next() as u8),
                    _ => frame[index] ^= 1 << (next() % 8),
                }
                let stat = match parse_before_rules(&view(&frame)) {
                    Ok(packet) => direct_stat(packet.address),
                    Err(punt) => punt.stat_index(),
                };
                tc.check(&format!("{} mutation {i}", case.name), &frame, 0, stat);
            }
        }
    });
}

fn direct_stat(address: Address) -> u32 {
    match address {
        Address::V4(_) => STAT_DIRECT_V4,
        Address::V6(_) => STAT_DIRECT_V6,
    }
}

type Rules<A> = ArrayOfMaps<MapData, LpmTrie<MapData, A, RuleValue>>;
type Entry<A> = (Key<A>, u32, u32);

struct Classifier<'a> {
    profile: &'static str,
    program: &'a SchedClassifier,
    state: Array<MapData, u32>,
    stats: PerCpuArray<MapData, u64>,
    v4: Rules<AddrV4>,
    v6: Rules<AddrV6>,
}

fn for_each_classifier(test: impl Fn(&mut Classifier<'_>)) {
    for (profile, object) in OBJECTS {
        let mut bpf = Ebpf::load(object).unwrap_or_else(|e| panic!("{profile}: load object: {e}"));
        let mut take = |name| {
            bpf.take_map(name)
                .unwrap_or_else(|| panic!("{profile}: missing {name}"))
        };
        let state = take(MAP_STATE).try_into().expect("state array");
        let stats = take(MAP_STATS).try_into().expect("per-CPU stats");
        let v4 = take(MAP_RULES_V4).try_into().expect("IPv4 slots");
        let v6 = take(MAP_RULES_V6).try_into().expect("IPv6 slots");
        let program: &mut SchedClassifier = bpf
            .program_mut("xudao_classify")
            .expect("classifier program")
            .try_into()
            .expect("TC classifier");
        program
            .load()
            .unwrap_or_else(|e| panic!("{profile}: load classifier: {e}"));
        test(&mut Classifier {
            profile,
            program,
            state,
            stats,
            v4,
            v6,
        });
    }
}

fn install<A: Pod>(slots: &mut Rules<A>, generation: u32, entries: &[Entry<A>]) {
    let mut trie = LpmTrie::create(MAX_RULES_HARD, BPF_F_NO_PREALLOC).expect("create LPM trie");
    for (id, (key, action, condition)) in entries.iter().enumerate() {
        let rule = RuleValue {
            action: *action,
            rule_id: id as u32,
            generation,
            condition: *condition,
        };
        trie.insert(key, &rule, 0).expect("insert rule");
    }
    slots
        .set(generation_slot(generation), &trie, 0)
        .expect("install trie");
}

impl Classifier<'_> {
    fn activate(&mut self, generation: u32) {
        self.state
            .set(0, &generation, 0)
            .expect("write publication word");
    }

    fn publish(&mut self, generation: u32, v4: &[Entry<AddrV4>], v6: &[Entry<AddrV6>]) {
        install(&mut self.v4, generation, v4);
        install(&mut self.v6, generation, v6);
        self.activate(generation);
    }

    fn publish_direct(&mut self) {
        self.publish(
            2,
            &[(Key::new(0, [0; 4]), ACTION_DIRECT, 0)],
            &[(Key::new(0, [0; 16]), ACTION_DIRECT, 0)],
        );
    }

    fn counters(&self) -> [u64; STATS_MAX_ENTRIES as usize] {
        std::array::from_fn(|index| {
            let values = self
                .stats
                .get(&(index as u32), 0)
                .expect("read per-CPU stats");
            values.iter().sum()
        })
    }

    fn check(&self, name: &str, frame: &[u8], input_mark: u32, stat: u32) {
        let profile = self.profile;
        let expected_mark = match stat {
            STAT_DIRECT_V4 | STAT_DIRECT_V6 => DIRECT_MARK,
            STAT_PROXY_UDP4_REQUEST => PROXY_UDP4_MARK,
            _ => input_mark,
        };
        let mut expected = self.counters();
        expected[stat as usize] += 1;

        // Linux UAPI __sk_buff starts with native u32 len, pkt_type, mark.
        // Supply just that prefix and leave room for the full context on output.
        const MARK: std::ops::Range<usize> = 8..12;
        let mut ctx_in = [0; MARK.end];
        ctx_in[MARK].copy_from_slice(&input_mark.to_ne_bytes());
        let mut ctx_out = [0xff; 256];
        let result = self
            .program
            .test_run(TestRunOptions {
                data_in: Some(frame),
                ctx_in: Some(&ctx_in),
                ctx_out: Some(&mut ctx_out),
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("{profile} {name}: BPF_PROG_TEST_RUN: {e}"));
        assert_eq!(result.return_value, TC_ACT_OK, "{profile} {name}");
        assert!(
            result.ctx_size_out as usize >= MARK.end,
            "{profile} {name}: missing skb mark"
        );
        let mark = u32::from_ne_bytes(ctx_out[MARK].try_into().expect("skb mark"));
        assert_eq!(mark, expected_mark, "{profile} {name}: skb mark");
        assert_eq!(
            self.counters(),
            expected,
            "{profile} {name}: expected only counter {stat} to increment"
        );
    }
}
