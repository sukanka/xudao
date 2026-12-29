use std::ffi::c_void;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use jni::objects::{JCharArray, JClass, JString};
use jni::sys::{
    JNI_ERR, JNI_OK, JNI_VERSION_1_6, JNIEnv, JavaVM, jclass, jint, jlong, jstring, jvalue,
};
use jni::{Env, EnvUnowned, JValue, Outcome, jni_sig, jni_str};
use xudao_config::{DIRECT, Mode, REJECT};
use xudao_core::{CoreError, Engine};

use crate::boundary::{DescriptorSlot, catch_status};
use crate::owner_uid::ANDROID_OWNERS;
use crate::protect::{android_protector, install_protect_fd};
use crate::{ForwarderError, ForwarderStats, control, management};

static DESCRIPTOR: DescriptorSlot = DescriptorSlot::new();
const E_ALREADY_RUNNING: jint = 3;
const E_PROTECT: jint = 8;
const E_INTERNAL: jint = 9;
const E_SUBSCRIPTION_RULES: jint = 13;
const E_ROUTING_REQUIRED: jint = 14;
const MAX_IMPORT_YAML_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMPORT_RESPONSE_BYTES: usize = 9 * 1024 * 1024;

#[cfg(panic = "abort")]
compile_error!("The Android JNI bridge requires panic = \"unwind\"");

// SAFETY: this is the unique JNI load hook with the VM's specified ABI.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: *mut JavaVM, _reserved: *mut c_void) -> jint {
    catch_status(JNI_ERR, || {
        if vm.is_null() {
            JNI_ERR
        } else {
            JNI_VERSION_1_6
        }
    })
}

// SAFETY: this is the unique JNI unload hook with the VM's specified ABI.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnUnload(_vm: *mut JavaVM, _reserved: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        management::unload();
        ANDROID_OWNERS.unload();
        android_protector().revoke();
        DESCRIPTOR.release();
    }));
}

fn install_callback(env: &mut Env<'_>, class: &JClass<'_>) -> jni::errors::Result<jint> {
    if management::occupied() {
        return Ok(E_ALREADY_RUNNING);
    }
    let vm = env.get_java_vm()?;
    let signature = jni_sig!("(I)Z");
    let method = env.get_static_method_id(class, jni_str!("protectFd"), &signature)?;
    let class = env.new_global_ref(class)?;
    let installed = install_protect_fd(android_protector(), move |fd| {
        vm.attach_current_thread(|env| {
            // SAFETY: the global class keeps the looked-up static (I)Z method alive.
            // The single jint is borrowed for this synchronous invocation only.
            let result = unsafe {
                env.call_static_method_unchecked(
                    &*class,
                    method,
                    signature.ret(),
                    &[jvalue { i: fd }],
                )
            };
            if env.exception_check() {
                env.exception_clear();
                return Ok(false);
            }
            result.and_then(|value| value.z())
        })
        .unwrap_or(false)
    });
    Ok(if installed.is_ok() {
        JNI_OK
    } else {
        E_ALREADY_RUNNING
    })
}

// SAFETY: the symbol and ABI match the static NativeBridge method ()I.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeInstallSocketProtector<'local>(
    mut env: EnvUnowned<'local>,
    class: JClass<'local>,
) -> jint {
    catch_status(E_INTERNAL, || {
        match env
            .with_env(|env| {
                let result = install_callback(env, &class);
                if env.exception_check() {
                    env.exception_clear();
                    return Ok(E_PROTECT);
                }
                result
            })
            .into_outcome()
        {
            Outcome::Ok(status) => status,
            Outcome::Err(_) => E_PROTECT,
            Outcome::Panic(_) => E_INTERNAL,
        }
    })
}

// Java strings can contain lone UTF-16 surrogates. Check the length before
// copying and reject malformed input instead of accepting a lossy replacement.
fn bounded_string(
    env: &mut Env<'_>,
    value: &JString<'_>,
    limit: usize,
) -> jni::errors::Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    let len = env
        .call_method(value, jni_str!("length"), jni_sig!("()I"), &[])?
        .i()? as usize;
    if len == 0 || len > limit {
        return Ok(None);
    }
    let chars = env
        .call_method(value, jni_str!("toCharArray"), jni_sig!("()[C"), &[])?
        .l()?;
    let chars = JCharArray::cast_local(env, chars)?;
    let mut units = vec![0; len];
    chars.get_region(env, 0, &mut units)?;
    Ok(String::from_utf16(&units)
        .ok()
        .filter(|s| s.len() <= limit && !s.contains('\0')))
}

fn path_arg(env: &mut Env<'_>, value: &JString<'_>) -> jni::errors::Result<Option<PathBuf>> {
    Ok(bounded_string(env, value, libc::PATH_MAX as usize - 1)?
        .map(PathBuf::from)
        .filter(|p| p.is_absolute()))
}

fn native_call<'local, T: Copy>(
    mut caller: EnvUnowned<'local>,
    fallback: T,
    call: impl FnOnce(&mut Env<'local>) -> jni::errors::Result<T>,
) -> T {
    catch_unwind(AssertUnwindSafe(|| {
        match caller
            .with_env(|env| {
                let result = call(env);
                if env.exception_check() {
                    env.exception_clear();
                    return Ok(fallback);
                }
                result
            })
            .into_outcome()
        {
            Outcome::Ok(value) => value,
            _ => fallback,
        }
    }))
    .unwrap_or(fallback)
}

struct ProfileInfo {
    code: jint,
    subscription_code: jint,
    dns: bool,
    fake_ip_range: Option<ipnet::IpNet>,
    routing: bool,
}

fn profile_info(
    env: &mut Env<'_>,
    root: &JString<'_>,
    profile: &JString<'_>,
    mtu: jint,
) -> jni::errors::Result<ProfileInfo> {
    let failure = |code| ProfileInfo {
        code,
        subscription_code: code,
        dns: false,
        fake_ip_range: None,
        routing: false,
    };
    let (Some(root), Some(profile)) = (path_arg(env, root)?, path_arg(env, profile)?) else {
        return Ok(failure(1));
    };
    if !(1280..=65535).contains(&mtu) {
        return Ok(failure(1));
    }
    let config = match crate::config::load(&root, &profile, mtu) {
        Ok(loaded) => loaded.config,
        Err(error) => return Ok(failure(error.code())),
    };
    // Count expanded rules and configured groups before the engine adds GLOBAL.
    let dns = config.dns.enable;
    let routing = !config.rules.is_empty()
        || !config.groups.is_empty()
        || config
            .outbounds
            .keys()
            .any(|name| !name.eq_ignore_ascii_case(DIRECT) && !name.eq_ignore_ascii_case(REJECT));

    let subscription_code = if !routing {
        ForwarderError::Config.code()
    } else if crate::config::pure_proxy_list(&config) {
        E_SUBSCRIPTION_RULES
    } else if config.mode == Mode::Rule && config.rules.is_empty() {
        E_ROUTING_REQUIRED
    } else {
        JNI_OK
    };

    // Construct the resolver and routes offline. Only nativeStart needs the
    // service's socket protector and starts listeners or health probes.
    Ok(match Engine::new(config) {
        Ok(engine) => ProfileInfo {
            code: JNI_OK,
            subscription_code,
            dns,
            fake_ip_range: match engine.enabled_dns_resolver() {
                Some(resolver) => match resolver.fake_ip_range() {
                    Ok(pool) => pool,
                    Err(_) => return Ok(failure(E_INTERNAL)),
                },
                None => None,
            },
            routing,
        },
        Err(CoreError::Unsupported(_)) => failure(ForwarderError::Unsupported.code()),
        Err(_) => failure(ForwarderError::Config.code()),
    })
}

// SAFETY: matches NativeBridge.nativeValidateConfig(String, String, int): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeValidateConfig<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    directory: JString<'l>,
    profile: JString<'l>,
    mtu: jint,
) -> jint {
    native_call(env, E_INTERNAL, |env| {
        Ok(profile_info(env, &directory, &profile, mtu)?.code)
    })
}

// SAFETY: matches NativeBridge.nativeSubscriptionStatus(String, String, int): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeSubscriptionStatus<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    root: JString<'l>,
    profile: JString<'l>,
    mtu: jint,
) -> jint {
    native_call(env, E_INTERNAL, |env| {
        Ok(profile_info(env, &root, &profile, mtu)?.subscription_code)
    })
}

// SAFETY: matches NativeBridge.nativeProfileInfo(String, String, int): String.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeProfileInfo<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    root: JString<'l>,
    profile: JString<'l>,
    mtu: jint,
) -> jstring {
    native_call(env, std::ptr::null_mut(), |env| {
        let info = profile_info(env, &root, &profile, mtu)?;
        let response = serde_json::json!({
            "code": info.code,
            "dns": info.dns,
            "fakeIpRange": info.fake_ip_range.map(|pool| pool.to_string()),
            "routing": info.routing
        });
        Ok(env.new_string(response.to_string())?.into_raw())
    })
}

// Bound the escaped JSON as it is written, before allocating a Java string.
struct ImportResponse(Vec<u8>);

impl io::Write for ImportResponse {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_IMPORT_RESPONSE_BYTES - self.0.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn import_plan_json(yaml: &str) -> Result<String, ForwarderError> {
    let plan = crate::import::plan(yaml)?;
    let mut response = ImportResponse(Vec::new());
    serde_json::to_writer(&mut response, &plan).map_err(|_| ForwarderError::Config)?;
    String::from_utf8(response.0).map_err(|_| ForwarderError::Internal)
}

// SAFETY: matches NativeBridge.nativeImportPlan(String): String.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeImportPlan<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    yaml: JString<'l>,
) -> jstring {
    native_call(env, std::ptr::null_mut(), |env| {
        let response = bounded_string(env, &yaml, MAX_IMPORT_YAML_BYTES)?
            .as_deref()
            .ok_or(ForwarderError::InvalidArgument)
            .and_then(import_plan_json)
            .unwrap_or_else(|error| serde_json::json!({"code": error.code()}).to_string());
        Ok(env.new_string(response)?.into_raw())
    })
}

// SAFETY: matches NativeBridge.nativeStart(long, String, String, int, int): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeStart<'l>(
    env: EnvUnowned<'l>,
    class: JClass<'l>,
    id: jlong,
    directory: JString<'l>,
    profile: JString<'l>,
    fd: jint,
    mtu: jint,
) -> jint {
    start(env, class, id, (directory, profile), (fd, mtu), false, None)
}

// SAFETY: matches NativeBridge.nativeStartGlobalNodes(long, String, String, int, int): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeStartGlobalNodes<'l>(
    env: EnvUnowned<'l>,
    class: JClass<'l>,
    id: jlong,
    directory: JString<'l>,
    profile: JString<'l>,
    fd: jint,
    mtu: jint,
) -> jint {
    start(env, class, id, (directory, profile), (fd, mtu), true, None)
}

// SAFETY: matches NativeBridge.nativeStartChecked(long, String, String, int, int, boolean, boolean): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeStartChecked<'l>(
    env: EnvUnowned<'l>,
    class: JClass<'l>,
    id: jlong,
    directory: JString<'l>,
    profile: JString<'l>,
    fd: jint,
    mtu: jint,
    global_nodes: bool,
    dns_enabled: bool,
) -> jint {
    start(
        env,
        class,
        id,
        (directory, profile),
        (fd, mtu),
        global_nodes,
        Some(dns_enabled),
    )
}

fn start<'l>(
    env: EnvUnowned<'l>,
    class: JClass<'l>,
    id: jlong,
    (directory, profile): (JString<'l>, JString<'l>),
    (fd, mtu): (jint, jint),
    global_nodes: bool,
    expected_dns: Option<bool>,
) -> jint {
    native_call(env, E_INTERNAL, |env| {
        let (Some(directory), Some(profile)) =
            (path_arg(env, &directory)?, path_arg(env, &profile)?)
        else {
            return Ok(1);
        };
        if id <= 0 || fd < 0 || !(1280..=65535).contains(&mtu) {
            return Ok(1);
        }
        let vm = env.get_java_vm()?;
        let signature = jni_sig!("(JI)V");
        let method = env.get_static_method_id(&class, jni_str!("onNativeEvent"), &signature)?;
        let class = env.new_global_ref(&class)?;
        Ok(management::start(
            management::Start {
                id,
                directory,
                profile,
                global_nodes,
                expected_dns,
                fd,
                mtu,
            },
            move |code| {
                let _ = vm.attach_current_thread_for_scope(|env| {
                    // SAFETY: the global declaring class pins the cached (JI)V method.
                    // Only the generation and sanitized terminal code cross threads.
                    let result = unsafe {
                        env.call_static_method_unchecked(
                            &*class,
                            method,
                            signature.ret(),
                            &[jvalue { j: id }, jvalue { i: code }],
                        )
                    };
                    if env.exception_check() {
                        env.exception_clear();
                    }
                    result.map(|_| ())
                });
            },
        ))
    })
}

// SAFETY: matches NativeBridge.nativeUpdateConfig(long, String): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeUpdateConfig<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    id: jlong,
    profile: JString<'l>,
) -> jint {
    native_call(env, E_INTERNAL, |env| {
        Ok(path_arg(env, &profile)?.map_or(1, |path| management::reload(id, path, false)))
    })
}

// SAFETY: matches NativeBridge.nativeUpdateGlobalNodes(long, String): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeUpdateGlobalNodes<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    id: jlong,
    profile: JString<'l>,
) -> jint {
    native_call(env, E_INTERNAL, |env| {
        Ok(path_arg(env, &profile)?.map_or(1, |path| management::reload(id, path, true)))
    })
}

// SAFETY: matches NativeBridge.nativeStop(long): int.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeStop(
    _env: *mut JNIEnv,
    _class: jclass,
    id: jlong,
) -> jint {
    catch_status(E_INTERNAL, || management::stop(id))
}

// SAFETY: matches NativeBridge.nativeStats(long): String. The returned local
// reference belongs to the calling Java frame and is never retained by Rust.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeStats<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    id: jlong,
) -> jstring {
    native_call(env, std::ptr::null_mut(), |env| {
        Ok(env
            .new_string(stats_json(management::stats(id)).to_string())?
            .into_raw())
    })
}

// SAFETY: matches NativeBridge.nativeControl(long, String): String. Only the
// checked UTF-8 copy leaves this frame, and the result is a local reference.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeControl<'l>(
    env: EnvUnowned<'l>,
    _class: JClass<'l>,
    id: jlong,
    request: JString<'l>,
) -> jstring {
    native_call(env, std::ptr::null_mut(), |env| {
        let response = bounded_string(env, &request, control::MAX_REQUEST_BYTES)?
            .ok_or(ForwarderError::InvalidArgument)
            .and_then(|text| management::control(id, text))
            .unwrap_or_else(|error| serde_json::json!({"code": error.code()}).to_string());
        Ok(env.new_string(response)?.into_raw())
    })
}

fn stats_json(result: Result<ForwarderStats, ForwarderError>) -> serde_json::Value {
    use serde_json::json;
    let stats = match result {
        Ok(stats) => stats,
        Err(error) => return json!({"code": error.code()}),
    };
    let tcp = stats.tcp;
    let udp = stats.udp;
    json!({
        "code": 0,
        "oversized_reads": stats.oversized_reads,
        "unhandled_packets": stats.unhandled_packets,
        "tcp": {
            "ingress_packets": stats.tcp_ingress,
            "egress_packets": stats.tcp_egress,
            "malformed": tcp.malformed,
            "unsupported": tcp.unsupported,
            "oversized": tcp.oversized,
            "flow_limit": tcp.flow_limit,
            "admission_limit": tcp.admission_limit,
            "unknown_tuple": tcp.unknown_tuple,
            "established": tcp.established,
            "dispatch_limit": tcp.dispatch_limit,
            "handshake_expired": tcp.handshake_expired,
            "live_flows": tcp.live_flows
        },
        "udp": {
            "ingress_packets": udp.ingress_packets,
            "forwarded_packets": udp.forwarded_packets,
            "egress_packets": udp.egress_packets,
            "oversized_reads": udp.oversized_reads,
            "drop_unsupported": udp.drop_unsupported,
            "drop_malformed": udp.drop_malformed,
            "drop_mtu": udp.drop_mtu,
            "drop_flow_limit": udp.drop_flow_limit,
            "drop_admission": udp.drop_admission,
            "drop_flow_queue": udp.drop_flow_queue,
            "drop_ingress_queue": udp.drop_ingress_queue,
            "drop_reply_queue": udp.drop_reply_queue,
            "drop_stopping": udp.drop_stopping,
            "flows_opened": udp.flows_opened,
            "flows_closed": udp.flows_closed,
            "flows_idle": udp.flows_idle,
            "flows_failed": udp.flows_failed,
            "handler_unsupported": udp.handler_unsupported,
            "handler_errors": udp.handler_errors,
            "dns_errors": udp.dns_errors
        }
    })
}

fn numeric_ip(endpoint: SocketAddr) -> String {
    match endpoint {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => format!("{}%{}", v6.ip(), v6.scope_id()),
        _ => endpoint.ip().to_string(),
    }
}

fn install_owner_uid(
    env: &mut Env<'_>,
    class: &JClass<'_>,
    ipv4: &JString<'_>,
    ipv6: &JString<'_>,
) -> jni::errors::Result<bool> {
    let (Some(ipv4), Some(ipv6)) = (
        bounded_string(env, ipv4, 15)?.and_then(|s| s.parse().ok()),
        bounded_string(env, ipv6, 45)?.and_then(|s| s.parse().ok()),
    ) else {
        return Ok(false);
    };
    let vm = env.get_java_vm()?;
    let signature = jni_sig!("(ILjava/lang/String;ILjava/lang/String;I)I");
    let method =
        env.get_static_method_id(class, jni_str!("lookupConnectionOwnerUid"), &signature)?;
    let class = env.new_global_ref(class)?;
    Ok(
        ANDROID_OWNERS.install(ipv4, ipv6, move |protocol, local, remote| {
            vm.attach_current_thread_for_scope(|env| {
                let local_ip = env.new_string(numeric_ip(local))?;
                let remote_ip = env.new_string(numeric_ip(remote))?;
                let args = [
                    JValue::Int(protocol as jint).as_jni(),
                    JValue::from(&local_ip).as_jni(),
                    JValue::Int(jint::from(local.port())).as_jni(),
                    JValue::from(&remote_ip).as_jni(),
                    JValue::Int(jint::from(remote.port())).as_jni(),
                ];
                // SAFETY: the global class pins this static method and its exact
                // signature. Both local strings live through the synchronous call.
                let result = unsafe {
                    env.call_static_method_unchecked(&*class, method, signature.ret(), &args)
                };
                if env.exception_check() {
                    env.exception_clear();
                    return Ok(-1);
                }
                result.and_then(|value| value.i())
            })
            .unwrap_or(-1)
        }),
    )
}

// SAFETY: the symbol and ABI match the static NativeBridge method (String,String)Z.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeInstallOwnerUid<'local>(
    mut env: EnvUnowned<'local>,
    class: JClass<'local>,
    ipv4: JString<'local>,
    ipv6: JString<'local>,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        matches!(
            env.with_env(|env| {
                let result = install_owner_uid(env, &class, &ipv4, &ipv6);
                if env.exception_check() {
                    env.exception_clear();
                    return Ok(false);
                }
                result
            })
            .into_outcome(),
            Outcome::Ok(true)
        )
    }))
    .unwrap_or(false)
}

// SAFETY: the symbol and ABI match the static NativeBridge method ()I.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeRevokeSocketProtector(
    _env: *mut JNIEnv,
    _class: jclass,
) -> jint {
    catch_status(E_INTERNAL, || {
        ANDROID_OWNERS.revoke();
        android_protector().revoke();
        JNI_OK
    })
}

// SAFETY: the symbol and ABI match the static NativeBridge method (I)Z.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeCanProtectSocket(
    _env: *mut JNIEnv,
    _class: jclass,
    path: jint,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        crate::protect::can_protect_socket(android_protector(), path)
    }))
    .unwrap_or(false)
}

// SAFETY: the symbol and ABI match the static DescriptorBridge method (I)I.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_DescriptorBridge_nativeAcquireDescriptor(
    _env: *mut JNIEnv,
    _class: jclass,
    fd: jint,
) -> jint {
    catch_status(E_INTERNAL, || match DESCRIPTOR.acquire(fd) {
        Ok(()) => JNI_OK,
        Err(error) => error.code(),
    })
}

// SAFETY: the symbol and ABI match the static DescriptorBridge method ()I.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_DescriptorBridge_nativeReleaseDescriptor(
    _env: *mut JNIEnv,
    _class: jclass,
) -> jint {
    catch_status(E_INTERNAL, || {
        DESCRIPTOR.release();
        JNI_OK
    })
}
