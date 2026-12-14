# CLI profile persistence

[Chinese](i18n/zh-CN/cli-profile.md)

The Linux CLI can remember controller selections and the domain behind each synthesized IPv4 address across restarts. Both settings default to `false` and work independently. Use the `profile` section in mihomo YAML or `[profile]` in native TOML. The TOML keys also accept underscores.

```yaml
profile:
  store-selected: true
  store-fake-ip: true
```

## Group selection

`PUT /proxies/{group}` records an explicit choice for a `select`, `url-test`, or `fallback` group. At startup the CLI restores only explicit choices; automatic selections are not stored. It matches saved group and member names ignoring ASCII case. The group must still support manual selection and the member must occur in its current expanded membership. `load-balance` groups continue to use their own selection policy.

When a saved member disappears, a configured `select` group falls back to `default-selected` or its first member, while `url-test` and `fallback` groups drop the saved preference and resume automatic selection. The runtime-only [`GLOBAL` selector](config.md#dashboard-proxy-selection-and-mode-switching) falls back to the first group by name, then the first proxy by name, then `DIRECT`.

`check` and `run` read the same choice table before downloading provider seeds. A valid saved choice takes precedence at every level of a nested group, including groups used by the startup DNS dialer. Bootstrap can use provider members expanded from local files, caches, or subscriptions already staged during the load. If the saved choice is waiting for an unavailable subscription, the group selects `REJECT` until that member appears and a download that depends on the choice can remain pending. An unreadable selector snapshot requires a seed when it prevents resolving the download route. Refreshes use the live selection. [Provider routing](provider-fetch-routing.md)

## Fake-IP

Restoring an assignment rebuilds both directions of the mapping. The CLI checks the IPv4 pool, usable host addresses, domain names, hosts overrides, fake-IP filters, expiration and capacity. Absolute deadlines include time spent offline. An ambiguous mapping, a future snapshot timestamp or an unsupported version invalidates the fake-IP snapshot. Expired mappings and obsolete domains are skipped. A changed pool starts fresh. Outstanding flush reservations and the allocation cursor survive a restart in the same pool.

`store-fake-ip` controls disk persistence only. On [Linux reload](config.md#57-in-process-reload), if both resolvers use fake-IP with the same IPv4 network and prefix length, the daemon retains eligible mappings, the cursor and unexpired address reservations even with persistence disabled. Shorter TTLs cannot release an address while an earlier A answer remains valid. Established flows keep their snapshot. The retired resolver can still look up existing addresses but cannot allocate new ones.

`POST /cache/fakeip/flush` clears live mappings and, with persistence enabled, checkpoints the reservations before acknowledging success. A failed write reports an error and the periodic writer retries. `POST /cache/dns/flush` operates on the separate response cache. [Fake-IP flush](adr/0023-fake-ip-cache-flush.md)

## Storage and shutdown

The effective data directory comes from `-d` or the config file's parent. For `/etc/xudao`, the CLI uses `/var/lib/xudao/profile/`. For other data directories it uses `profile/` directly beneath the directory. One data directory corresponds to one profile. Separate daemons with independent choices need distinct data directories.

The CLI creates `profile/` with mode `0700` and writes `selected.json` and `fake-ip.json` with mode `0600`. It checks ownership and permissions on reads. Snapshots use xudao's versioned JSON format. Selector storage allows 16,384 choices with names up to 4,096 bytes and an 8 MiB file limit. Fake-IP storage allows up to 65,536 mappings and a 32 MiB file limit. The resolver's configured capacity can be lower.

The daemon coalesces changes every five seconds, checkpoints after an accepted configuration reload, and joins the writer on orderly shutdown. Each write synchronizes a temporary file, renames it within the private directory and synchronizes the directory. A crash can lose changes made after the last successful checkpoint. Enabling a section during reload checkpoints current memory. Disabling a previously enabled section during reload removes its file. `check` reads enabled profile sections and leaves profile files untouched. The Android embedded engine keeps its existing in-memory behavior. [Design decision](adr/0034-cli-profile-persistence.md)
