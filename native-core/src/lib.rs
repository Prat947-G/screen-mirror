pub mod crypto;
pub mod fec;
pub mod jitter;
pub mod transport;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni::objects::{GlobalRef, JByteArray, JByteBuffer, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jlongArray, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};

use crate::crypto::zeroize_bytes;
use crate::transport::NativeTransport;

struct DirectBufSlot {
    ptr: *mut u8,
    cap: usize,
    _global_ref: GlobalRef,
}

unsafe impl Send for DirectBufSlot {}
unsafe impl Sync for DirectBufSlot {}

#[derive(Clone)]
struct TransportEntry {
    transport: Arc<NativeTransport>,
    video_direct: Arc<Mutex<Option<DirectBufSlot>>>,
    audio_direct: Arc<Mutex<Option<DirectBufSlot>>>,
}

static TRANSPORTS: OnceLock<Mutex<HashMap<jlong, TransportEntry>>> = OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn registry() -> &'static Mutex<HashMap<jlong, TransportEntry>> {
    TRANSPORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_entry(handle: jlong) -> Option<TransportEntry> {
    if handle <= 0 {
        return None;
    }
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.get(&handle).cloned()
}

fn get_transport(handle: jlong) -> Option<Arc<NativeTransport>> {
    get_entry(handle).map(|e| e.transport)
}

fn extract_direct_slot(env: &JNIEnv, buf: &JByteBuffer) -> Option<DirectBufSlot> {
    if buf.is_null() {
        return None;
    }
    let ptr = env.get_direct_buffer_address(buf).ok()?;
    let cap = env.get_direct_buffer_capacity(buf).ok()?;
    if ptr.is_null() || cap == 0 {
        return None;
    }
    let global_ref = env.new_global_ref(buf).ok()?;
    Some(DirectBufSlot {
        ptr,
        cap,
        _global_ref: global_ref,
    })
}

fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().fold(0u8, |acc, &b| acc | b) == 0
}

fn with_attached_env<F>(vm: &JavaVM, f: F)
where
    F: FnOnce(&mut JNIEnv),
{
    let mut env = match vm.get_env() {
        Ok(env) => env,
        Err(_) => match vm.attach_current_thread_permanently() {
            Ok(env) => env,
            Err(_) => return,
        },
    };
    f(&mut env);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn deliver_byte_callback(
    vm: &JavaVM,
    callback: &GlobalRef,
    method_name: &str,
    data: &[u8],
    flags: u8,
    timestamp_us: i64,
) {
    with_attached_env(vm, |env| {
        let Ok(jbytes) = env.byte_array_from_slice(data) else {
            return;
        };
        let _ = env.call_method(
            callback.as_obj(),
            method_name,
            "([BIJ)V",
            &[
                JValue::Object(&jbytes),
                JValue::Int(flags as jint),
                JValue::Long(timestamp_us),
            ],
        );
        let _ = env.delete_local_ref(jbytes);
    });
}

#[allow(clippy::too_many_arguments)]
fn deliver_frame_or_direct(
    vm: &JavaVM,
    callback: &GlobalRef,
    direct_slot: &Mutex<Option<DirectBufSlot>>,
    direct_method: &str,
    fallback_method: &str,
    data: &[u8],
    flags: u8,
    timestamp_us: i64,
) {
    let guard = direct_slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref slot) = *guard {
        if !data.is_empty() && data.len() <= slot.cap && data.len() <= (jint::MAX as usize) {
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), slot.ptr, data.len());
            }
            with_attached_env(vm, |env| {
                let _ = env.call_method(
                    callback.as_obj(),
                    direct_method,
                    "(IIJ)V",
                    &[
                        JValue::Int(data.len() as jint),
                        JValue::Int(flags as jint),
                        JValue::Long(timestamp_us),
                    ],
                );
            });
            return;
        }
    }
    drop(guard);
    deliver_byte_callback(vm, callback, fallback_method, data, flags, timestamp_us);
}

fn deliver_pli_callback(vm: &JavaVM, callback: &GlobalRef) {
    with_attached_env(vm, |env| {
        let _ = env.call_method(callback.as_obj(), "onPliRequested", "()V", &[]);
    });
}

fn deliver_input_callback(
    vm: &JavaVM,
    callback: &GlobalRef,
    action: u8,
    norm_x: u16,
    norm_y: u16,
) {
    with_attached_env(vm, |env| {
        let _ = env.call_method(
            callback.as_obj(),
            "onInputEvent",
            "(III)V",
            &[
                JValue::Int(action as jint),
                JValue::Int(norm_x as jint),
                JValue::Int(norm_y as jint),
            ],
        );
    });
}

fn deliver_volume_callback(vm: &JavaVM, callback: &GlobalRef, volume_pct: u8) {
    with_attached_env(vm, |env| {
        let _ = env.call_method(
            callback.as_obj(),
            "onVolumeControl",
            "(I)V",
            &[JValue::Int(volume_pct as jint)],
        );
    });
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeInit(
    env: JNIEnv,
    _cls: JClass,
    tx_key_arr: JByteArray,
    rx_key_arr: JByteArray,
    tx_prefix_arr: JByteArray,
    rx_prefix_arr: JByteArray,
) -> jlong {
    let Ok(mut tx_vec) = env.convert_byte_array(tx_key_arr) else {
        return 0;
    };
    let Ok(mut rx_vec) = env.convert_byte_array(rx_key_arr) else {
        zeroize_bytes(&mut tx_vec);
        return 0;
    };
    let Ok(mut tx_pref_vec) = env.convert_byte_array(tx_prefix_arr) else {
        zeroize_bytes(&mut tx_vec);
        zeroize_bytes(&mut rx_vec);
        return 0;
    };
    let Ok(mut rx_pref_vec) = env.convert_byte_array(rx_prefix_arr) else {
        zeroize_bytes(&mut tx_vec);
        zeroize_bytes(&mut rx_vec);
        zeroize_bytes(&mut tx_pref_vec);
        return 0;
    };

    if tx_vec.len() != 32
        || rx_vec.len() != 32
        || tx_pref_vec.len() != 4
        || rx_pref_vec.len() != 4
        || is_all_zero(&tx_vec)
        || is_all_zero(&rx_vec)
    {
        zeroize_bytes(&mut tx_vec);
        zeroize_bytes(&mut rx_vec);
        zeroize_bytes(&mut tx_pref_vec);
        zeroize_bytes(&mut rx_pref_vec);
        return 0;
    }

    let mut tx_key = [0u8; 32];
    let mut rx_key = [0u8; 32];
    let mut tx_prefix = [0u8; 4];
    let mut rx_prefix = [0u8; 4];
    tx_key.copy_from_slice(&tx_vec);
    rx_key.copy_from_slice(&rx_vec);
    tx_prefix.copy_from_slice(&tx_pref_vec);
    rx_prefix.copy_from_slice(&rx_pref_vec);

    zeroize_bytes(&mut tx_vec);
    zeroize_bytes(&mut rx_vec);
    zeroize_bytes(&mut tx_pref_vec);
    zeroize_bytes(&mut rx_pref_vec);

    let transport = Arc::new(NativeTransport::new(tx_key, rx_key, tx_prefix, rx_prefix));
    zeroize_bytes(&mut tx_key);
    zeroize_bytes(&mut rx_key);
    zeroize_bytes(&mut tx_prefix);
    zeroize_bytes(&mut rx_prefix);

    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let entry = TransportEntry {
        transport,
        video_direct: Arc::new(Mutex::new(None)),
        audio_direct: Arc::new(Mutex::new(None)),
    };
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(handle, entry);
    handle
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSetDirectBuffers(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    video_buf: JByteBuffer,
    audio_buf: JByteBuffer,
) -> jboolean {
    let Some(entry) = get_entry(handle) else {
        return JNI_FALSE;
    };
    let Some(video_slot) = extract_direct_slot(&env, &video_buf) else {
        return JNI_FALSE;
    };
    let Some(audio_slot) = extract_direct_slot(&env, &audio_buf) else {
        return JNI_FALSE;
    };
    *entry.video_direct.lock().unwrap_or_else(|e| e.into_inner()) = Some(video_slot);
    *entry.audio_direct.lock().unwrap_or_else(|e| e.into_inner()) = Some(audio_slot);
    JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeStart(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    local_bind: JString,
    remote_peer: JString,
    callback_obj: JObject,
) -> jboolean {
    let Some(entry) = get_entry(handle) else {
        return JNI_FALSE;
    };
    let transport = entry.transport;
    let video_direct = entry.video_direct;
    let audio_direct = entry.audio_direct;

    let Ok(bind_str) = env.get_string(&local_bind) else {
        return JNI_FALSE;
    };
    let bind_rust: String = bind_str.into();

    let peer_addr: Option<SocketAddr> = if !remote_peer.is_null() {
        env.get_string(&remote_peer)
            .ok()
            .and_then(|s| String::from(s).parse::<SocketAddr>().ok())
    } else {
        None
    };

    let Ok(vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(cb_ref) = env.new_global_ref(callback_obj) else {
        return JNI_FALSE;
    };
    let Ok(audio_vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(pli_vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(input_vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(volume_vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let audio_cb_ref = cb_ref.clone();
    let pli_cb_ref = cb_ref.clone();
    let input_cb_ref = cb_ref.clone();
    let volume_cb_ref = cb_ref.clone();

    match transport.bind_and_start(
        &bind_rust,
        peer_addr,
        move |frame| {
            deliver_frame_or_direct(
                &vm,
                &cb_ref,
                &video_direct,
                "onNativeDirectFrame",
                "onNativeFrame",
                &frame.data,
                frame.flags,
                frame.timestamp_us,
            );
        },
        move |audio_bytes, flags, timestamp_us| {
            deliver_frame_or_direct(
                &audio_vm,
                &audio_cb_ref,
                &audio_direct,
                "onAudioDirectFrame",
                "onAudioFrame",
                audio_bytes,
                flags,
                timestamp_us,
            );
        },
        move || {
            deliver_pli_callback(&pli_vm, &pli_cb_ref);
        },
        move |action, norm_x, norm_y| {
            deliver_input_callback(&input_vm, &input_cb_ref, action, norm_x, norm_y);
        },
        move |volume_pct| {
            deliver_volume_callback(&volume_vm, &volume_cb_ref, volume_pct);
        },
    ) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSendAckNack(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    fec_repairs: jlong,
    dropped_frames: jlong,
) -> jboolean {
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    let fec = fec_repairs.max(0) as u64;
    let drops = dropped_frames.max(0) as u64;
    match transport.send_ack_nack(fec, drops) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSendVideoFrame(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    nal_bytes: JByteArray,
    flags: jint,
    timestamp_us: jlong,
    fec_group_size: jint,
) -> jboolean {
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    let Ok(bytes) = env.convert_byte_array(nal_bytes) else {
        return JNI_FALSE;
    };
    let clamped_fec = fec_group_size.clamp(0, 255) as u8;
    match transport.send_video_frame(&bytes, flags as u8, timestamp_us, clamped_fec) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSendAudioFrame(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    audio_bytes: JByteArray,
    flags: jint,
    timestamp_us: jlong,
) -> jboolean {
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    let Ok(bytes) = env.convert_byte_array(audio_bytes) else {
        return JNI_FALSE;
    };
    match transport.send_audio_frame(&bytes, flags as u8, timestamp_us) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSendInputEvent(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    action: jint,
    norm_x: jint,
    norm_y: jint,
) -> jboolean {
    if !(0..=2).contains(&action) || !(0..=65535).contains(&norm_x) || !(0..=65535).contains(&norm_y) {
        return JNI_FALSE;
    }
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    match transport.send_input_event(action as u8, norm_x as u16, norm_y as u16) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeSendControlVolume(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    volume_pct: jint,
) -> jboolean {
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    let clamped = volume_pct.clamp(0, 100) as u8;
    match transport.send_control_volume(clamped) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeRebindNetwork(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    new_local_bind: JString,
    remote_peer: JString,
) -> jboolean {
    let Some(transport) = get_transport(handle) else {
        return JNI_FALSE;
    };
    let Ok(bind_str) = env.get_string(&new_local_bind) else {
        return JNI_FALSE;
    };
    let bind_rust: String = bind_str.into();
    let peer_addr: Option<SocketAddr> = if !remote_peer.is_null() {
        env.get_string(&remote_peer)
            .ok()
            .and_then(|s| String::from(s).parse::<SocketAddr>().ok())
    } else {
        None
    };
    match transport.rebind_socket(&bind_rust, peer_addr) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeGetTelemetry(
    env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jlongArray {
    let Ok(arr) = env.new_long_array(6) else {
        return std::ptr::null_mut();
    };
    let Some(transport) = get_transport(handle) else {
        return arr.into_raw();
    };
    let snap = transport.telemetry_snapshot();
    let vals: [jlong; 6] = snap.map(|v| v as jlong);
    let _ = env.set_long_array_region(&arr, 0, &vals);
    arr.into_raw()
}

#[no_mangle]
pub extern "system" fn Java_com_screenmirror_nativecore_NativeEngine_nativeStop(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    if handle <= 0 {
        return;
    }
    let removed = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&handle)
    };
    if let Some(entry) = removed {
        entry.transport.stop();
    }
}
