use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::objects::JClass;
use jni::sys::{JNI_ERR, JNI_OK, JNI_VERSION_1_6, JNIEnv, JavaVM, jclass, jint, jvalue};
use jni::{Env, EnvUnowned, Outcome, jni_sig, jni_str};

use crate::boundary::{DescriptorSlot, catch_status};
use crate::protect::{android_protector, install_protect_fd};

static DESCRIPTOR: DescriptorSlot = DescriptorSlot::new();
const E_ALREADY_RUNNING: jint = 3;
const E_PROTECT: jint = 8;
const E_INTERNAL: jint = 9;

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
        android_protector().revoke();
        DESCRIPTOR.release();
    }));
}

fn install_callback(env: &mut Env<'_>, class: &JClass<'_>) -> jni::errors::Result<jint> {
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

// SAFETY: the symbol and ABI match the static NativeBridge method ()I.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_xudao_android_NativeBridge_nativeRevokeSocketProtector(
    _env: *mut JNIEnv,
    _class: jclass,
) -> jint {
    catch_status(E_INTERNAL, || {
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
