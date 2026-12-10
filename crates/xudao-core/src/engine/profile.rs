//! Linux CLI profile storage. Embedded engines have no filesystem writer.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;
use std::time::Duration;

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use xudao_config::{DnsMode, GroupKind, PreparedConfig, ProfileConfig, ProviderRefreshError};
use xudao_dns::FakeIpSnapshot;
use xudao_proxy::{Dialer, Outbound};

use super::{CoreError, Engine, EngineState, SelectorChoice};
mod storage;
pub use storage::ProfileStore;
use storage::{FAKE_IP, SELECTED, SnapshotFile, invalid};

const INTERVAL: Duration = Duration::from_secs(5);
const MAX_SELECTIONS: usize = 16_384;
const MAX_NAME_BYTES: usize = 4096;
type Choices = Vec<(String, String)>;

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= MAX_NAME_BYTES
}

#[derive(Default)]
struct SavedChoices(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for SavedChoices {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct ChoicesVisitor;
        impl<'de> Visitor<'de> for ChoicesVisitor {
            type Value = SavedChoices;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded list of select group and member names")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SavedChoices, A::Error> {
                let mut selected = BTreeMap::new();
                while let Some((name, member)) = seq.next_element::<(String, String)>()? {
                    if selected.len() == MAX_SELECTIONS
                        || !valid_name(&name)
                        || !valid_name(&member)
                        || selected.insert(name.to_ascii_lowercase(), member).is_some()
                    {
                        return Err(A::Error::custom("invalid select choice"));
                    }
                }
                Ok(SavedChoices(selected))
            }
        }
        de.deserialize_seq(ChoicesVisitor)
    }
}

impl ProfileStore {
    pub(crate) fn load_selections(&self) -> Result<BTreeMap<String, String>, &'static str> {
        self.read::<SavedChoices>(SELECTED)
            .map(|saved| saved.unwrap_or_default().0)
            .map_err(|_| "cannot restore selector snapshot [profile-selected-invalid]")
    }

    /// Build the final engine before publishing seeds or starting listeners and health tasks.
    pub fn build_engine(&self, prepared: &PreparedConfig) -> Result<Engine, CoreError> {
        let mut engine = Engine::new(prepared.loaded.config.clone())?;
        let state = engine.current();
        if state.config.profile.store_selected {
            let mut selected = state
                .shared
                .group_selection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut restored = 0;
            for (name, group) in &state.groups {
                if group.kind == GroupKind::Select
                    && let Some(saved) = prepared.selections.get(&name.to_ascii_lowercase())
                {
                    if let Some(member) = group
                        .members
                        .iter()
                        .find(|member| member.eq_ignore_ascii_case(saved))
                    {
                        selected.groups.insert(
                            name.clone(),
                            SelectorChoice {
                                member: member.clone(),
                                explicit: true,
                            },
                        );
                        restored += 1;
                    } else if guarded_saved_selection(&state, name) == Some(saved.as_str()) {
                        restored += 1;
                    }
                }
            }
            let stale = prepared.selections.len() - restored;
            if stale != 0 {
                tracing::warn!(
                    stale,
                    "ignored obsolete select choices [profile-selected-stale]"
                );
            }
        }
        if saves_fake_ip(&state) {
            let restored = self.read::<FakeIpSnapshot>(FAKE_IP).and_then(|snapshot| {
                if let Some(snapshot) = snapshot {
                    state
                        .resolver
                        .restore_fake_ip(snapshot)
                        .map_err(io::Error::other)?;
                }
                Ok(())
            });
            if let Err(error) = restored {
                tracing::warn!(%error, "cannot restore fake-IP snapshot [profile-fake-ip-invalid]");
            }
        }
        engine.profile = Some(Arc::new(ProfileRuntime {
            store: self.clone(),
            checkpoint: Mutex::new(Checkpoint::new(&state.config.profile)),
        }));
        Ok(engine)
    }
}

pub(super) struct ProfileRuntime {
    store: ProfileStore,
    checkpoint: Mutex<Checkpoint>,
}

impl ProfileRuntime {
    fn save(&self, engine: &Engine, only_fake_ip: bool) -> io::Result<()> {
        self.checkpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .save_sections(&self.store, engine, only_fake_ip)
    }

    pub(super) fn save_flush(&self, engine: &Engine) -> io::Result<()> {
        self.save(engine, true)
    }
}

impl Engine {
    /// Checkpoint the accepted configuration, including sections disabled by a reload.
    pub async fn checkpoint_profile(self: &Arc<Self>) -> io::Result<()> {
        let Some(profile) = self.profile.clone() else {
            return Ok(());
        };
        let engine = Arc::clone(self);
        tokio::task::spawn_blocking(move || profile.save(&engine, false))
            .await
            .map_err(io::Error::other)?
    }

    /// Start periodic checkpoints on first enable and join the last checkpoint on shutdown.
    pub fn start_profile_writer(self: &Arc<Self>) -> io::Result<Option<ProfileWriter>> {
        let flags = &self.config().profile;
        if !flags.store_selected && !flags.store_fake_ip {
            return Ok(None);
        }
        let Some(profile) = self.profile.clone() else {
            return Ok(None);
        };
        let engine = Arc::clone(self);
        let (stop, receiver) = mpsc::sync_channel::<()>(1);
        let worker = thread::Builder::new()
            .name("xudao-profile".into())
            .spawn(move || {
                let mut failed = false;
                loop {
                    let stopping =
                        receiver.recv_timeout(INTERVAL) != Err(mpsc::RecvTimeoutError::Timeout);
                    let result = profile.save(&engine, false);
                    if let Err(error) = &result
                        && (!failed || stopping)
                    {
                        tracing::warn!(%error, "cannot save CLI profile [profile-write-failed]");
                    }
                    failed = result.is_err();
                    if stopping {
                        break;
                    }
                }
            })?;
        Ok(Some(ProfileWriter {
            stop,
            worker: Some(worker),
        }))
    }
}

impl EngineState {
    pub(crate) fn live_provider_route(
        &self,
        selector: &str,
    ) -> Result<(&Outbound, &Dialer), ProviderRefreshError> {
        let Some(fallbacks) = self
            .config
            .provider_source
            .as_ref()
            .map(|source| source.temporary_group_fallbacks())
            .filter(|fallbacks| !fallbacks.is_empty())
        else {
            return self.provider_route(selector);
        };

        let active = self
            .generation_active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*active {
            return Err(crate::provider_refresh::retired());
        }
        let unavailable = || {
            ProviderRefreshError::new(
                "provider-route-unavailable",
                "download selector has no available outbound",
            )
        };
        // A nested choice must come from one selector revision. choose_member
        // reads selection state itself and advances each round-robin group once.
        let revision = || {
            self.shared
                .group_selection
                .read()
                .map(|selection| selection.revision)
                .map_err(|_| unavailable())
        };
        let initial_revision = revision()?;
        let mut member = selector.to_owned();
        for depth in 0..=16 {
            if let Some((canonical, outbound)) = self.find_outbound(&member) {
                if initial_revision != revision()? {
                    return Err(unavailable());
                }
                self.activate_provider_node(canonical);
                return Ok((outbound, &self.dialer));
            }
            if depth == 16 {
                break;
            }
            let (canonical, group) = self.find_group(&member).ok_or_else(unavailable)?;
            member = self
                .choose_member(canonical, group, true)
                .ok_or_else(unavailable)?;
            if fallbacks.contains(canonical)
                && group
                    .empty_fallback
                    .as_ref()
                    .is_some_and(|fallback| fallback.eq_ignore_ascii_case(&member))
            {
                return Err(ProviderRefreshError::new(
                    "provider-route-unavailable",
                    "download selector is still waiting for provider members",
                ));
            }
        }
        Err(unavailable())
    }

    pub(crate) fn restore_recovered_saved_selections(&self) {
        let Some(source) = &self.config.provider_source else {
            return;
        };
        let mut selected = self
            .shared
            .group_selection
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, choice) in &mut selected.groups {
            if !choice.explicit
                && source
                    .guarded_saved_selection(name)
                    .is_some_and(|saved| choice.member.eq_ignore_ascii_case(saved))
            {
                choice.explicit = true;
            }
        }
    }
}

pub struct ProfileWriter {
    stop: mpsc::SyncSender<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for ProfileWriter {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            tracing::error!("profile worker terminated [profile-worker-failed]");
        }
    }
}

fn saves_fake_ip(state: &EngineState) -> bool {
    let config = &state.config;
    config.profile.store_fake_ip && config.dns.enable && config.dns.mode == DnsMode::FakeIp
}

#[derive(Default)]
struct Section {
    managed: bool,
    revision: Option<u64>,
}

impl Section {
    fn save<T: Serialize>(
        &mut self,
        store: &ProfileStore,
        file: SnapshotFile,
        enabled: bool,
        snapshot: io::Result<Option<(u64, T)>>,
    ) -> io::Result<()> {
        if enabled {
            self.managed = true;
            if let Some((revision, data)) = snapshot? {
                store.write(file, &data)?;
                self.revision = Some(revision);
            }
        } else if self.managed {
            store.remove(file)?;
            *self = Self::default();
        }
        Ok(())
    }
}

struct Checkpoint {
    generation: Weak<EngineState>,
    selected: Section,
    fake_ip: Section,
}

impl Checkpoint {
    fn new(flags: &ProfileConfig) -> Self {
        Self {
            generation: Weak::new(),
            selected: Section {
                managed: flags.store_selected,
                revision: None,
            },
            fake_ip: Section {
                managed: flags.store_fake_ip,
                revision: None,
            },
        }
    }

    fn save_sections(
        &mut self,
        store: &ProfileStore,
        engine: &Engine,
        only_fake_ip: bool,
    ) -> io::Result<()> {
        let live = engine.running();
        let generation = live.as_ref().map(|live| {
            live.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let state = engine.current();
        let current = Arc::downgrade(&state);
        if !self.generation.ptr_eq(&current) {
            self.selected.revision = None;
            self.fake_ip.revision = None;
            self.fake_ip.managed |= state.config.profile.store_fake_ip;
            self.generation = current;
        }
        let store_selected = state.config.profile.store_selected;
        let selected = if store_selected && !only_fake_ip {
            explicit_choices(&state, self.selected.revision)
        } else {
            Ok(None)
        };
        let store_fake_ip = saves_fake_ip(&state);
        let fake_ip = if store_fake_ip {
            state
                .resolver
                .fake_ip_snapshot(self.fake_ip.revision)
                .map_err(io::Error::other)
        } else {
            Ok(None)
        };
        drop(generation);
        let selections = if only_fake_ip {
            Ok(())
        } else {
            self.selected
                .save(store, SELECTED, store_selected, selected)
        };
        let addresses = self.fake_ip.save(store, FAKE_IP, store_fake_ip, fake_ip);
        selections.and(addresses)
    }
}

fn explicit_choices(
    state: &EngineState,
    previous: Option<u64>,
) -> io::Result<Option<(u64, Choices)>> {
    let selected = state
        .shared
        .group_selection
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if previous == Some(selected.revision) {
        return Ok(None);
    }
    let mut rows = Vec::new();
    let mut bytes = 0;
    for (name, choice) in &selected.groups {
        let member = if choice.explicit {
            Some(choice.member.as_str())
        } else {
            guarded_saved_selection(state, name)
        };
        if let Some(member) = member {
            if rows.len() == MAX_SELECTIONS || !valid_name(name) || !valid_name(member) {
                return Err(invalid());
            }
            bytes += name.len() + member.len();
            if bytes > SELECTED.limit {
                return Err(invalid());
            }
            rows.push((name.clone(), member.to_owned()));
        }
    }
    Ok(Some((selected.revision, rows)))
}

fn guarded_saved_selection<'a>(state: &'a EngineState, group: &str) -> Option<&'a str> {
    state
        .config
        .provider_source
        .as_ref()?
        .guarded_saved_selection(group)
}

#[cfg(test)]
mod tests;
