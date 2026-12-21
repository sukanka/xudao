# Android VPN configuration

Call `xudao_android::config::load(private_dir, config_path, mtu)` on the engine management thread for startup and reload. It returns an `xudao_config::LoadedConfig` containing the normalized snapshot and warnings. Pass the MTU used by `VpnService.Builder.setMtu` and an absolute config path. Obtain the trusted directory independently from the app's internal storage context. Use its canonical spelling when constructing the config path so system directory aliases are resolved before loading. A dedicated directory with mode `0700` works on both Android and Linux hosts.

Pass `loaded.config` to `Engine::new`, wrap the engine in `Arc`, and await `start_embedded()`. On reload, load the file again with the active VPN MTU and pass the resulting config to `RunningServer::reload`. DNS and scheduled health checks start after validation. A rejected reload keeps serving the active configuration. [Embedded lifecycle](android-native.md#embedded-core-lifecycle)

## Private inputs

Save `.toml`, `.yaml` or `.yml` configurations and their local data beneath the trusted directory. Use mode `0600` for files. Write updates to a temporary file in the same directory, fsync it, then rename it over the live file.

The loader walks from a directory descriptor with `openat` and `O_NOFOLLOW`. It checks the opened file's owner, permissions, type and size and reads from that descriptor. Symlinks in the root, intermediate directories or final filename fail validation. Configuration and data paths containing `..` also fail. The app must own the trusted directory and its data subdirectories and prevent other users from writing them.

The configuration limit is 4 MiB. File rule providers work in both frontends. The mihomo frontend also expands file proxy providers and their groups. Relative provider paths resolve beside the configuration file. Each provider has an 8 MiB limit and a load accepts up to 64 MiB of provider data. Unused local rule providers receive the same file checks. Scheduled polls, manual refreshes and publication checks use the original directory descriptor even after the directory is renamed. An invalid replacement leaves the last accepted provider active. `AndroidForwarder::reload` also reads the profile through the directory descriptor opened at startup. [Packet forwarder](android-forwarder.md)

The embedded loader stays offline. The app's [offline import for Clash YAML](android-app.md#offline-import-for-clash-yaml) converts linked providers to local files and prepares route exclusions for `VpnService.Builder` before loading.

HTTP providers and providers declaring a `url` return `E_UNSUPPORTED`, including unused definitions, preseeded caches and `DIRECT` download selectors. The check runs before cache lookup and HTTP bootstrap. Group and provider health-check URLs remain configuration data during loading.

Local GeoIP and GeoSite databases support explicit paths or discovery beside the configuration file, with a 256 MiB limit per database. The snapshot holds the checked geo descriptors. Later DNS matcher construction opens those same inodes through `/proc/self/fd`. Keep the configuration snapshot alive while using its geo paths.

## VPN settings

| Setting                                                                                  | Effective behavior                                                                                                                                                                        |
| ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tun.enable`, device, stack and Linux routing switches                                   | `tun.enable` becomes false. The loader warns about the ignored switches and preserves their values for reload comparison.                                                                 |
| `tun.mtu`                                                                                | The VPN MTU supplies the effective value. An explicit value must match. The supported argument range is 576–65535.                                                                        |
| Route exclusions, route-selection lists, explicit routing mark, enabled or required eBPF | Loading fails with `E_UNSUPPORTED`.                                                                                                                                                       |
| Inbound listeners and control API                                                        | The loader clears them and reports a warning. An embedded configuration may omit listeners.                                                                                               |
| `dns.listen`, `dns.enable`, `tun.dns-hijack`                                             | The listener address becomes `127.0.0.1:0`. The engine uses the assigned port when DNS is enabled. Explicit hijack entries generate a warning.                                            |
| `general.max_tcp_connections` / `max-tcp-connections`                                    | An explicit value from 1 through 1024 sets the TCP adapter live-flow cap. The default remains 256. Changing the effective cap requires a restart. Values above 1024 fail with `E_CONFIG`. |
| Rules, groups, outbounds, DNS policy, sniffer and process mode                           | The shared frontends retain these settings. Android supplies UID attribution where available.                                                                                             |

Use `AndroidForwarder::start` and `AndroidForwarder::reload` to apply the profile's TCP flow cap. The forwarder creates the TCP adapter with the effective `TcpLimits` and rejects a live cap change. A standalone embedded `Engine` has no Android TCP adapter, so it cannot control `general.max_tcp_connections` or change the flow budget.

`AndroidConfigError::code()` returns `1` (`E_INVALID_ARGUMENT`) for an invalid path argument or VPN MTU, `2` (`E_CONFIG`) for file, parse, validation or MTU mismatch errors, and `10` (`E_UNSUPPORTED`) for unsupported features. Its messages are safe to expose across JNI. Provider credentials and parser input stay out of the error.

[ADR 0011 §5.1](adr/0011-android-vpnservice.md#51-config-source-and-validation)
