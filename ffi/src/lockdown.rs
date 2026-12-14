// Jackson Coxson

use std::ptr::null_mut;
use std::time::Duration;

use idevice::{IdeviceError, IdeviceService, lockdown::LockdownClient, provider::IdeviceProvider};
use plist_ffi::plist_t;

use crate::{
    IdeviceFfiError, IdeviceHandle, IdevicePairingFile, ffi_err, provider::IdeviceProviderHandle,
    run_global_timeout, run_sync_local, run_with_timeout,
};
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
use crate::{core_device_proxy::AdapterHandle, rsd::RsdHandshakeHandle};
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
use idevice::RsdService as _;

/// Caller-owned FFI allocation. A timed-out request drops the inner stream and
/// leaves this allocation as an unusable tombstone until the caller frees it.
pub struct LockdowndClientHandle(pub Option<LockdownClient>);

unsafe fn lockdown_client_mut<'a>(
    handle: *mut LockdowndClientHandle,
) -> Result<&'a mut LockdownClient, IdeviceError> {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return Err(IdeviceError::FfiInvalidArg);
    };
    handle.0.as_mut().ok_or_else(|| {
        IdeviceError::InternalError(
            "Lockdown client was invalidated after a timeout; create a fresh client".into(),
        )
    })
}

fn invalidate_if_timeout<T, U>(client: &mut Option<T>, result: &Result<U, IdeviceError>) {
    if matches!(result, Err(IdeviceError::Timeout)) {
        client.take();
    }
}

/// Connects to lockdownd service using provider
///
/// # Arguments
/// * [`provider`] - An IdeviceProvider
/// * [`client`] - On success, will be set to point to a newly allocated LockdowndClient handle
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `provider` must be a valid pointer to a handle allocated by this library
/// `client` must be a valid, non-null pointer to a location where the handle will be stored
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_connect(
    provider: *mut IdeviceProviderHandle,
    client: *mut *mut LockdowndClientHandle,
) -> *mut IdeviceFfiError {
    if provider.is_null() || client.is_null() {
        tracing::error!("Null pointer provided");
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let res: Result<LockdownClient, IdeviceError> = run_sync_local(async move {
        let provider_ref: &dyn IdeviceProvider = unsafe { &*(*provider).0 };
        LockdownClient::connect(provider_ref).await
    });

    match res {
        Ok(r) => {
            let boxed = Box::new(LockdowndClientHandle(Some(r)));
            unsafe { *client = Box::into_raw(boxed) };
            null_mut()
        }
        Err(e) => {
            let _ = unsafe { Box::from_raw(provider) };
            ffi_err!(e)
        }
    }
}

/// Creates a new LockdownClient via RSD
///
/// # Arguments
/// * [`provider`] - An adapter created by this library
/// * [`handshake`] - An RSD handshake from the same provider
/// * [`client`] - On success, will be set to point to a newly allocated LockdownClient handle
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `provider` must be a valid pointer to a handle allocated by this library
/// `handshake` must be a valid pointer to a handle allocated by this library
/// `client` must be a valid, non-null pointer to a location where the handle will be stored
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_connect_rsd(
    provider: *mut AdapterHandle,
    handshake: *mut RsdHandshakeHandle,
    client: *mut *mut LockdowndClientHandle,
) -> *mut IdeviceFfiError {
    if provider.is_null() || handshake.is_null() || client.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }
    let res: Result<LockdownClient, IdeviceError> =
        run_sync_local(run_global_timeout(|| async move {
            let provider_ref = unsafe { &mut (*provider).0 };
            let handshake_ref = unsafe { &mut (*handshake).0 };
            LockdownClient::connect_rsd(provider_ref, handshake_ref).await
        }));

    match res {
        Ok(r) => {
            let boxed = Box::new(LockdowndClientHandle(Some(r)));
            unsafe { *client = Box::into_raw(boxed) };
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Stable result codes for `lockdownd_probe_retained_rsd`.
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
pub const IDEVICE_RETAINED_RSD_PROBE_ALIVE: i32 = 0;
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
pub const IDEVICE_RETAINED_RSD_PROBE_CLOSED: i32 = 1;
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
pub const IDEVICE_RETAINED_RSD_PROBE_TRANSIENT: i32 = 2;
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
pub const IDEVICE_RETAINED_RSD_PROBE_INVALID_RESPONSE: i32 = 3;
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
pub const IDEVICE_RETAINED_RSD_PROBE_INVALID_ARGUMENT: i32 = 4;

#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
fn classify_retained_probe_error(error: &IdeviceError) -> i32 {
    match error {
        IdeviceError::NoEstablishedConnection => IDEVICE_RETAINED_RSD_PROBE_CLOSED,
        IdeviceError::Socket(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            IDEVICE_RETAINED_RSD_PROBE_CLOSED
        }
        IdeviceError::Socket(_) | IdeviceError::Timeout => IDEVICE_RETAINED_RSD_PROBE_TRANSIENT,
        _ => IDEVICE_RETAINED_RSD_PROBE_INVALID_RESPONSE,
    }
}

/// Performs one bounded GetValue request over an existing RSD adapter.
///
/// This does not reconnect or mutate the adapter. A timeout or ordinary socket
/// error is reported as transient so callers can retain the session and retry
/// on the next real network-path change. A closed adapter is a separate result.
///
/// # Safety
/// `provider` and `handshake` must be valid handles created by this library.
/// `timeout_ms` must be greater than zero.
#[cfg(all(feature = "core_device_proxy", feature = "rsd"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_probe_retained_rsd(
    provider: *mut AdapterHandle,
    handshake: *mut RsdHandshakeHandle,
    timeout_ms: u32,
) -> i32 {
    if provider.is_null() || handshake.is_null() || timeout_ms == 0 {
        return IDEVICE_RETAINED_RSD_PROBE_INVALID_ARGUMENT;
    }

    let result: Result<(), IdeviceError> = run_sync_local(run_with_timeout(
        Duration::from_millis(u64::from(timeout_ms)),
        || async move {
            let provider_ref = unsafe { &mut (*provider).0 };
            let handshake_ref = unsafe { &mut (*handshake).0 };
            let mut client = LockdownClient::connect_rsd(provider_ref, handshake_ref).await?;
            let value = client
                .get_value(Some("UniqueDeviceID"), None)
                .await?;
            if value.as_string().is_some_and(|identifier| !identifier.is_empty()) {
                Ok(())
            } else {
                Err(IdeviceError::UnexpectedResponse(
                    "Cached RSD returned an invalid device identity".into(),
                ))
            }
        },
    ));

    match result {
        Ok(()) => IDEVICE_RETAINED_RSD_PROBE_ALIVE,
        Err(error) => classify_retained_probe_error(&error),
    }
}

#[cfg(all(test, feature = "core_device_proxy", feature = "rsd"))]
mod retained_probe_tests {
    use super::*;

    #[test]
    fn retained_probe_classifies_closed_and_transient_errors_by_type() {
        assert_eq!(
            classify_retained_probe_error(&IdeviceError::NoEstablishedConnection),
            IDEVICE_RETAINED_RSD_PROBE_CLOSED
        );
        assert_eq!(
            classify_retained_probe_error(&IdeviceError::Socket(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            ))),
            IDEVICE_RETAINED_RSD_PROBE_CLOSED
        );
        assert_eq!(
            classify_retained_probe_error(&IdeviceError::Timeout),
            IDEVICE_RETAINED_RSD_PROBE_TRANSIENT
        );
        assert_eq!(
            classify_retained_probe_error(&IdeviceError::Socket(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "path transition",
            ))),
            IDEVICE_RETAINED_RSD_PROBE_TRANSIENT
        );
    }
}

/// Creates a new LockdowndClient from an existing Idevice connection
///
/// # Arguments
/// * [`socket`] - An IdeviceSocket handle.
/// * [`client`] - On success, will be set to point to a newly allocated LockdowndClient handle
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `socket` must be a valid pointer to a handle allocated by this library. The socket is consumed,
/// and maybe not be used again.
/// `client` must be a valid, non-null pointer to a location where the handle will be stored
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_new(
    socket: *mut IdeviceHandle,
    client: *mut *mut LockdowndClientHandle,
) -> *mut IdeviceFfiError {
    if socket.is_null() || client.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }
    let socket = unsafe { Box::from_raw(socket) }.0;
    let r = LockdownClient::new(socket);
    let boxed = Box::new(LockdowndClientHandle(Some(r)));
    unsafe { *client = Box::into_raw(boxed) };
    null_mut()
}

/// Starts a session with lockdownd
///
/// # Arguments
/// * `client` - A valid LockdowndClient handle
/// * `pairing_file` - An IdevicePairingFile alocated by this library
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `client` must be a valid pointer to a handle allocated by this library
/// `pairing_file` must be a valid plist_t containing a pairing file
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_start_session(
    client: *mut LockdowndClientHandle,
    pairing_file: *mut IdevicePairingFile,
) -> *mut IdeviceFfiError {
    let res: Result<_, IdeviceError> = run_sync_local(async move {
        let client_ref = unsafe { lockdown_client_mut(client) }?;
        let pairing_file_ref = unsafe { &(*pairing_file).0 };

        client_ref.start_session(pairing_file_ref).await
    });

    match res {
        Ok(_) => null_mut(),
        Err(e) => ffi_err!(e),
    }
}

/// Starts a service through lockdownd
///
/// # Arguments
/// * `client` - A valid LockdowndClient handle
/// * `identifier` - The service identifier to start (null-terminated string)
/// * `port` - Pointer to store the returned port number
/// * `ssl` - Pointer to store whether SSL should be enabled
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `client` must be a valid pointer to a handle allocated by this library
/// `identifier` must be a valid null-terminated string
/// `port` and `ssl` must be valid pointers
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_start_service(
    client: *mut LockdowndClientHandle,
    identifier: *const libc::c_char,
    port: *mut u16,
    ssl: *mut bool,
) -> *mut IdeviceFfiError {
    if identifier.is_null() || port.is_null() || ssl.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let identifier = unsafe { std::ffi::CStr::from_ptr(identifier) }
        .to_string_lossy()
        .into_owned();

    let res: Result<(u16, bool), IdeviceError> = run_sync_local(async move {
        let client_ref = unsafe { lockdown_client_mut(client) }?;
        client_ref.start_service(identifier).await
    });

    match res {
        Ok((p, s)) => {
            unsafe {
                *port = p;
                *ssl = s;
            }
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Pairs with the device using lockdownd
///
/// # Arguments
/// * `client` - A valid LockdowndClient handle
/// * `host_id` - The host ID (null-terminated string)
/// * `system_buid` - The system BUID (null-terminated string)
/// * `pairing_file` - On success, will be set to point to a newly allocated IdevicePairingFile handle
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `client` must be a valid pointer to a handle allocated by this library
/// `host_id` must be a valid null-terminated string
/// `system_buid` must be a valid null-terminated string
/// `pairing_file` must be a valid, non-null pointer to a location where the handle will be stored
#[unsafe(no_mangle)]
#[cfg(feature = "pair")]
pub unsafe extern "C" fn lockdownd_pair(
    client: *mut LockdowndClientHandle,
    host_id: *const libc::c_char,
    system_buid: *const libc::c_char,
    host_name: *const libc::c_char,
    pairing_file: *mut *mut IdevicePairingFile,
) -> *mut IdeviceFfiError {
    if client.is_null() || host_id.is_null() || system_buid.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let host_id = unsafe {
        std::ffi::CStr::from_ptr(host_id)
            .to_string_lossy()
            .into_owned()
    };
    let system_buid = unsafe {
        std::ffi::CStr::from_ptr(system_buid)
            .to_string_lossy()
            .into_owned()
    };

    let host_name = if host_name.is_null() {
        None
    } else {
        Some(
            match unsafe { std::ffi::CStr::from_ptr(host_name) }.to_str() {
                Ok(v) => v,
                Err(_) => {
                    return ffi_err!(IdeviceError::FfiInvalidString);
                }
            },
        )
    };

    let res = run_sync_local(async move {
        let client_ref = unsafe { lockdown_client_mut(client) }?;

        client_ref.pair(host_id, system_buid, host_name).await
    });

    match res {
        Ok(pairing_file_res) => {
            let boxed_pairing_file = Box::new(IdevicePairingFile(pairing_file_res));
            unsafe { *pairing_file = Box::into_raw(boxed_pairing_file) };
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Gets a value from lockdownd. If the request times out, this client handle is
/// invalidated and must not be reused; the caller retains ownership and must free
/// it normally before creating a fresh connection.
///
/// # Arguments
/// * `client` - A valid LockdowndClient handle
/// * `key` - The value to get (null-terminated string)
/// * `domain` - The value to get (null-terminated string)
/// * `out_plist` - Pointer to store the returned plist value
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `client` must be a valid pointer to a handle allocated by this library
/// `value` must be a valid null-terminated string
/// `out_plist` must be a valid pointer to store the plist
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_get_value(
    client: *mut LockdowndClientHandle,
    key: *const libc::c_char,
    domain: *const libc::c_char,
    out_plist: *mut plist_t,
) -> *mut IdeviceFfiError {
    if client.is_null() || out_plist.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let value = if key.is_null() {
        None
    } else {
        Some(match unsafe { std::ffi::CStr::from_ptr(key) }.to_str() {
            Ok(v) => v,
            Err(_) => {
                return ffi_err!(IdeviceError::FfiInvalidString);
            }
        })
    };

    let domain = if domain.is_null() {
        None
    } else {
        Some(match unsafe { std::ffi::CStr::from_ptr(domain) }.to_str() {
            Ok(v) => v,
            Err(_) => {
                return ffi_err!(IdeviceError::FfiInvalidString);
            }
        })
    };

    let res: Result<plist::Value, IdeviceError> =
        run_sync_local(run_global_timeout(|| async move {
            let client_ref = unsafe { lockdown_client_mut(client) }?;
            client_ref.get_value(value, domain).await
        }));

    if let Some(handle) = unsafe { client.as_mut() } {
        invalidate_if_timeout(&mut handle.0, &res);
    }

    match res {
        Ok(value) => {
            unsafe {
                *out_plist = plist_ffi::PlistWrapper::new_node(value).into_ptr();
            }
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Tells the device to enter recovery mode
///
/// # Arguments
/// * `client` - A valid LockdowndClient handle
///
/// # Returns
/// An IdeviceFfiError on error, null on success
///
/// # Safety
/// `client` must be a valid pointer to a handle allocated by this library
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_enter_recovery(
    client: *mut LockdowndClientHandle,
) -> *mut IdeviceFfiError {
    if client.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let res: Result<(), IdeviceError> = run_sync_local(async move {
        let client_ref = unsafe { lockdown_client_mut(client) }?;
        client_ref.enter_recovery().await
    });

    match res {
        Ok(_) => null_mut(),
        Err(e) => ffi_err!(e),
    }
}

/// Sets a value in lockdownd  
///  
/// # Arguments  
/// * `client` - A valid LockdowndClient handle  
/// * `key` - The key to set (null-terminated string)  
/// * `value` - The value to set as a plist  
/// * `domain` - The domain to set in (null-terminated string, optional)  
///  
/// # Returns  
/// An IdeviceFfiError on error, null on success  
///  
/// # Safety  
/// `client` must be a valid pointer to a handle allocated by this library  
/// `key` must be a valid null-terminated string  
/// `value` must be a valid plist  
/// `domain` must be a valid null-terminated string or NULL  
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_set_value(
    client: *mut LockdowndClientHandle,
    key: *const libc::c_char,
    value: plist_t,
    domain: *const libc::c_char,
) -> *mut IdeviceFfiError {
    if client.is_null() || key.is_null() || value.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let key = match unsafe { std::ffi::CStr::from_ptr(key) }.to_str() {
        Ok(k) => k,
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };

    let domain = if domain.is_null() {
        None
    } else {
        Some(match unsafe { std::ffi::CStr::from_ptr(domain) }.to_str() {
            Ok(d) => d,
            Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
        })
    };

    let value = unsafe { &mut *value }.borrow_self().clone();

    let res: Result<(), IdeviceError> = run_sync_local(async move {
        let client_ref = unsafe { lockdown_client_mut(client) }?;
        client_ref.set_value(key, value, domain).await
    });

    match res {
        Ok(_) => null_mut(),
        Err(e) => ffi_err!(e),
    }
}

/// Frees a LockdowndClient handle
///
/// # Arguments
/// * [`handle`] - The handle to free
///
/// # Safety
/// `handle` must be a valid pointer to the handle that was allocated by this library,
/// or NULL (in which case this function does nothing)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lockdownd_client_free(handle: *mut LockdowndClientHandle) {
    if !handle.is_null() {
        tracing::debug!("Freeing lockdownd_client");
        let _ = unsafe { Box::from_raw(handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn timed_out_request_drops_inner_client_but_preserves_caller_owned_handle() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut inner = Some(DropProbe(dropped.clone()));
        let timed_out = run_sync_local(crate::run_with_timeout(
            Duration::from_millis(10),
            || async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<(), IdeviceError>(())
            },
        ));
        assert!(matches!(&timed_out, Err(IdeviceError::Timeout)));
        invalidate_if_timeout(&mut inner, &timed_out);
        assert!(inner.is_none());
        assert!(dropped.load(Ordering::SeqCst));

        let handle = Box::into_raw(Box::new(LockdowndClientHandle(None)));
        assert!(matches!(
            unsafe { lockdown_client_mut(handle) },
            Err(IdeviceError::InternalError(_))
        ));
        // The FFI caller still owns the allocation and can free it normally.
        unsafe { lockdownd_client_free(handle) };
    }

    #[test]
    fn non_timeout_error_does_not_invalidate_client() {
        let mut inner = Some(7_u8);
        let failed: Result<(), IdeviceError> = Err(IdeviceError::FfiInvalidArg);
        invalidate_if_timeout(&mut inner, &failed);
        assert_eq!(inner, Some(7));
    }
}
