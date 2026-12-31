use std::ops::ControlFlow::{self, Break, Continue};

use super::{Engine, Flow, Rule, RuleSetMatcher};
use DomainDecision::{Certain, Consensus, NoMatch, Uncertain};
use Verdict::{No, Unknown, Yes};

/// First-match policy across possible domains, before resolving any group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainDecision<'a> {
    /// The same rule wins for every name.
    Certain(&'a Rule),
    /// Different winning rules name the same policy.
    Consensus(&'a str),
    /// Policies disagree, or only some names have a match.
    Uncertain,
    /// No name has a matching rule.
    NoMatch,
}

impl Engine {
    /// Ignore `flow.domain` and check the first-match policy across unseen names.
    /// With `defer_process`, an evaluated process condition returns `Break(())`
    /// so the caller can enrich the flow once and retry with deferral disabled.
    pub fn match_unknown_domain(
        &self,
        flow: &Flow<'_>,
        defer_process: bool,
    ) -> ControlFlow<(), DomainDecision<'_>> {
        self.match_unknown_domain_filtered(flow, defer_process, |_| true)
            .0
    }

    /// Like [`Self::match_unknown_domain`], ignoring rules whose target is
    /// rejected by `accept`. The predicate is static per rule, so every
    /// candidate name observes the same eligible rule set; the bool reports
    /// whether any rule was skipped.
    pub fn match_unknown_domain_filtered(
        &self,
        flow: &Flow<'_>,
        defer_process: bool,
        mut accept: impl FnMut(&str) -> bool,
    ) -> (ControlFlow<(), DomainDecision<'_>>, bool) {
        // Each unknown can win if all earlier unknowns miss. The first definite
        // match closes that set, so later rules cannot affect the decision.
        let mut possible: Option<&Rule> = None;
        let mut skipped = false;
        for rule in self.rules() {
            let verdict = match rule.evaluate_unknown_domain(flow, defer_process) {
                Continue(verdict) => verdict,
                // Preserve demand-before-skip: an ineligible target must not
                // request process metadata, while an eligible one pauses.
                Break(()) => {
                    if accept(rule.target()) {
                        return (Break(()), skipped);
                    }
                    skipped = true;
                    continue;
                }
            };
            // A definite No can never contribute policy, so do not run the
            // target eligibility walk or report a spurious skip for it.
            if verdict == No {
                continue;
            }
            if !accept(rule.target()) {
                skipped = true;
                continue;
            }
            if possible.is_some_and(|first| !first.same_policy(rule)) {
                return (Continue(Uncertain), skipped);
            }
            if verdict == Yes {
                return (
                    Continue(match possible {
                        Some(first) => Consensus(first.target()),
                        None => Certain(rule),
                    }),
                    skipped,
                );
            }
            possible.get_or_insert(rule);
        }
        // Without a definite fallback, missing every rule is also possible.
        (
            Continue(if possible.is_some() {
                Uncertain
            } else {
                NoMatch
            }),
            skipped,
        )
    }

    /// Compare ordinary first matches for a caller-bounded set of names.
    /// An empty set yields `NoMatch`. Process deferral works as in
    /// [`Self::match_unknown_domain`].
    pub fn match_domain_candidates(
        &self,
        flow: &Flow<'_>,
        candidates: &[String],
        defer_process: bool,
    ) -> ControlFlow<(), DomainDecision<'_>> {
        self.match_domain_candidates_filtered(flow, candidates, defer_process, |_| true)
            .0
    }

    /// Like [`Self::match_domain_candidates`], ignoring targets rejected by
    /// `accept`. The same static eligible rule set applies to every candidate;
    /// the bool reports whether any candidate lookup skipped a matched target.
    pub fn match_domain_candidates_filtered(
        &self,
        flow: &Flow<'_>,
        candidates: &[String],
        defer_process: bool,
        mut accept: impl FnMut(&str) -> bool,
    ) -> (ControlFlow<(), DomainDecision<'_>>, bool) {
        let Some((first, rest)) = candidates.split_first() else {
            return (Continue(NoMatch), false);
        };
        let mut skipped = false;
        let mut lookup = |domain: &str| {
            let named = Flow {
                domain: Some(domain),
                ..*flow
            };
            if defer_process {
                let (result, filtered) = self.match_until_process_filtered(&named, &mut accept);
                skipped |= filtered;
                result.map_break(|_| ())
            } else {
                let (result, filtered) = self.route_with_rule_filtered(&named, &mut accept);
                skipped |= filtered;
                Continue(result.map(|(_, rule)| rule))
            }
        };
        let first = match lookup(first) {
            Continue(rule) => rule,
            Break(()) => return (Break(()), skipped),
        };
        let mut decision = first.map_or(NoMatch, Certain);
        for candidate in rest {
            let candidate = match lookup(candidate) {
                Continue(rule) => rule,
                Break(()) => return (Break(()), skipped),
            };
            match (first, candidate) {
                (None, None) => {}
                (Some(a), Some(b)) if std::ptr::eq(a, b) => {}
                (Some(a), Some(b)) if a.same_policy(b) => decision = Consensus(a.target()),
                _ => return (Continue(Uncertain), skipped),
            }
        }
        (Continue(decision), skipped)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Yes,
    No,
    Unknown,
}

impl Rule {
    fn same_policy(&self, other: &Self) -> bool {
        // Outbounds and groups share one ASCII case-insensitive namespace.
        self.target().eq_ignore_ascii_case(other.target())
    }

    fn evaluate_unknown_domain(
        &self,
        flow: &Flow<'_>,
        defer_process: bool,
    ) -> ControlFlow<(), Verdict> {
        match self {
            Self::Domain { .. }
            | Self::DomainSuffix { .. }
            | Self::DomainKeyword { .. }
            | Self::DomainRegex { .. }
            | Self::DomainWildcard { .. }
            | Self::GeoSite { .. } => Continue(Unknown),
            Self::GeoSiteSet { matcher, .. }
            | Self::RuleSet {
                matcher: RuleSetMatcher::Domain(matcher),
                ..
            } => Continue(if matcher.is_empty() { No } else { Unknown }),
            Self::And { rules, .. } | Self::Or { rules, .. } => {
                if rules.is_empty() {
                    return Continue(No);
                }
                // A later false conjunct or true disjunct settles earlier unknowns.
                let (decisive, mut result) = if matches!(self, Self::And { .. }) {
                    (No, Yes)
                } else {
                    (Yes, No)
                };
                for child in rules {
                    let verdict = child.evaluate_unknown_domain(flow, defer_process)?;
                    if verdict == decisive {
                        return Continue(decisive);
                    }
                    if verdict == Unknown {
                        result = Unknown;
                    }
                }
                Continue(result)
            }
            Self::Not { rules, .. } => match rules.as_slice() {
                [child] => Continue(match child.evaluate_unknown_domain(flow, defer_process)? {
                    Yes => No,
                    No => Yes,
                    Unknown => Unknown,
                }),
                _ => Continue(No),
            },
            // Keep this exhaustive so new predicates have to declare their domain dependence.
            Self::IpCidr { .. }
            | Self::RuleSet {
                matcher: RuleSetMatcher::Ip(_) | RuleSetMatcher::SrcIp(_),
                ..
            }
            | Self::SrcIpCidr { .. }
            | Self::IpSuffix { .. }
            | Self::SrcIpSuffix { .. }
            | Self::SrcGeoIp { .. }
            | Self::SrcGeoIpSet { .. }
            | Self::InType { .. }
            | Self::InUser { .. }
            | Self::Dscp { .. }
            | Self::SrcMac { .. }
            | Self::IpAsn { .. }
            | Self::IpAsnSet { .. }
            | Self::SrcIpAsn { .. }
            | Self::SrcIpAsnSet { .. }
            | Self::DstPort { .. }
            | Self::SrcPort { .. }
            | Self::InPort { .. }
            | Self::InName { .. }
            | Self::Network { .. }
            | Self::GeoIp { .. }
            | Self::GeoIpSet { .. }
            | Self::ProcessName { .. }
            | Self::ProcessPath { .. }
            | Self::ProcessNameWildcard { .. }
            | Self::ProcessPathWildcard { .. }
            | Self::ProcessNameRegex { .. }
            | Self::ProcessPathRegex { .. }
            | Self::Uid { .. }
            | Self::Match { .. } => {
                let mut requested = false;
                let matched = self.matches_with_process(flow, &mut || requested = true);
                if defer_process && requested {
                    return Break(());
                }
                Continue(if matched { Yes } else { No })
            }
        }
    }
}
