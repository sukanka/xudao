use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

use jni_sys::{JNI_ERR, JNI_OK, JNI_VERSION_1_6, JNIEnv, JavaVM, jclass, jint};

use crate::boundary::{DescriptorSlot, catch_status};

static DESCRIPTOR: DescriptorSlot = DescriptorSlot::new();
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
    let _ = catch_unwind(AssertUnwindSafe(|| DESCRIPTOR.release()));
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
