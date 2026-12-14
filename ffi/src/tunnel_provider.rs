//! FFI functions for creating tunnels to iOS/tvOS/visionOS devices.
//!
//! These produce an `AdapterHandle` + `RsdHandshakeHandle` — the same types
//! used by every `_connect_rsd` function (e.g. `debug_proxy_connect_rsd`).
//!
//! Three paths:
//! - **USB via CoreDeviceProxy**: `tunnel_create_usb` / `tunnel_pair_usb`
//! - **Network via RemoteXPC** (NCM/USB Ethernet): `tunnel_create_remotexpc`
//! - **Network via raw RPPairing** (Wi-Fi/LAN): `tunnel_create_rppairing`

use std::ffi::{CStr, c_char, c_void};
use std::ptr::null_mut;
use std::time::Duration;

use idevice::RemoteXpcClient;
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::{
    IdeviceError, IdeviceService, core_device_proxy::CoreDeviceProxy, provider::IdeviceProvider,
    rsd::RsdHandshake,
};

use crate::core_device_proxy::AdapterHandle;
use crate::rp_pairing_file::{RpPairingFileHandle, RpPairingPeerDeviceC, peer_device_to_c};
use crate::rsd::RsdHandshakeHandle;
use crate::run_global_timeout;
use crate::util::{SockAddr, idevice_sockaddr, idevice_socklen_t};
use crate::{
    IdeviceFfiError, ffi_err, provider::IdeviceProviderHandle, run_sync_local, run_with_timeout,
};
use tokio_socks::{Error as Socks5Error, tcp::Socks5Stream};

struct PinCtx(*mut c_void);
unsafe impl Send for PinCtx {}
unsafe impl Sync for PinCtx {}

// Bounds async tunnel-setup work. It cannot interrupt synchronous C callbacks.
const TUNNEL_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Authenticated loopback SOCKS5 route supplied by the embedding application.
/// The loopback restriction prevents credentials being sent to a network proxy.
#[derive(Clone)]
struct Socks5Proxy {
    endpoint: std::net::SocketAddr,
    username: String,
    password: String,
}

impl Socks5Proxy {
    fn new(
        endpoint: std::net::SocketAddr,
        username: String,
        password: String,
    ) -> Result<Self, IdeviceError> {
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err(IdeviceError::InternalError(
                "SOCKS5 proxy must use a non-zero loopback endpoint".into(),
            ));
        }
        if username.is_empty()
            || password.is_empty()
            || username.len() > 255
            || password.len() > 255
        {
            return Err(IdeviceError::InternalError(
                "SOCKS5 credentials must be non-empty and at most 255 bytes".into(),
            ));
        }
        Ok(Self {
            endpoint,
            username,
            password,
        })
    }
}

async fn connect_tcp(
    target: std::net::SocketAddr,
    proxy: Option<&Socks5Proxy>,
) -> Result<tokio::net::TcpStream, IdeviceError> {
    match proxy {
        Some(proxy) => Socks5Stream::connect_with_password(
            proxy.endpoint,
            target,
            proxy.username.as_str(),
            proxy.password.as_str(),
        )
        .await
        .map(Socks5Stream::into_inner)
        .map_err(|e| IdeviceError::InternalError(format!("SOCKS5 connect to {target}: {e}"))),
        None => tokio::net::TcpStream::connect(target)
            .await
            .map_err(|e| IdeviceError::InternalError(format!("TCP connect to {target}: {e}"))),
    }
}

/// Shared logic: given a connected & paired `RemotePairingClient`, create
/// the TLS-PSK tunnel and return adapter + handshake.
async fn finish_tunnel(
    rpc: &mut idevice::remote_pairing::RemotePairingClient<
        impl idevice::remote_pairing::RpPairingSocketProvider,
    >,
    connect_addr: std::net::SocketAddr,
    proxy: Option<&Socks5Proxy>,
) -> Result<(idevice::tcp::handle::AdapterHandle, RsdHandshake), IdeviceError> {
    use idevice::remote_pairing::connect_tls_psk_tunnel_native;

    let tunnel_port = rpc.create_tcp_listener().await?;
    let mut tunnel_addr = connect_addr;
    tunnel_addr.set_port(tunnel_port);
    let tunnel_stream = run_global_timeout(|| connect_tcp(tunnel_addr, proxy))
        .await
        .map_err(|error| match error {
            IdeviceError::Timeout => IdeviceError::Timeout,
            other => IdeviceError::InternalError(format!("TLS tunnel: {other}")),
        })?;
    let tunnel = connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key()).await?;

    let client_ip: std::net::IpAddr = tunnel
        .info
        .client_address
        .parse()
        .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
    let server_ip: std::net::IpAddr = tunnel
        .info
        .server_address
        .parse()
        .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
    let mtu = tunnel.info.mtu as usize;
    let rsd_port = tunnel.info.server_rsd_port;

    let raw = tunnel.into_inner();
    let mut adapter = idevice::tcp::adapter::Adapter::new(Box::new(raw), client_ip, server_ip);
    adapter.set_mss(mtu.saturating_sub(60));

    // Keep the adapter local and unspawned until the initial RSD handshake
    // finishes. AdapterHandle starts an independent task; if its connect path
    // stalls, dropping only the FFI future cannot cancel that task.
    let handshake = establish_initial_rsd_handshake(&mut adapter, rsd_port).await?;
    Ok((adapter.to_async_handle(), handshake))
}

async fn establish_initial_rsd_handshake(
    adapter: &mut idevice::tcp::adapter::Adapter,
    rsd_port: u16,
) -> Result<RsdHandshake, IdeviceError> {
    let mut stream = idevice::tcp::stream::AdapterStream::connect(adapter, rsd_port)
        .await
        .map_err(|error| IdeviceError::InternalError(format!("RSD service connect: {error}")))?;
    let handshake = RsdHandshake::new(&mut stream).await?;
    stream
        .close()
        .await
        .map_err(|error| IdeviceError::InternalError(format!("RSD service close: {error}")))?;
    Ok(handshake)
}

/// Bounds asynchronous transport and tunnel setup. A synchronous C PIN callback
/// (when supplied) runs inline and cannot be interrupted by this deadline, so
/// wall-clock duration may exceed `timeout` by the callback's duration.
async fn create_rppairing_tunnel_with_timeout(
    socket_addr: std::net::SocketAddr,
    hostname: &str,
    pairing_file: &mut RpPairingFile,
    pair_if_needed: bool,
    proxy: Option<&Socks5Proxy>,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: &PinCtx,
    timeout: Duration,
) -> Result<(idevice::tcp::handle::AdapterHandle, RsdHandshake), IdeviceError> {
    run_with_timeout(timeout, || async {
        let stream = run_global_timeout(|| connect_tcp(socket_addr, proxy))
            .await
            .map_err(|error| match error {
                IdeviceError::Timeout => IdeviceError::Timeout,
                other => IdeviceError::InternalError(format!("Remote Pairing: {other}")),
            })?;
        let conn = RpPairingSocket::new(stream);
        let mut rpc = RemotePairingClient::new(conn, hostname);
        rpc.connect_with_options_fallible(pairing_file, pair_if_needed, async || {
            get_pin(pin_callback, pin_context)
        })
        .await?;
        finish_tunnel(&mut rpc, socket_addr, proxy).await
    })
    .await
}

fn write_result(
    adapter: idevice::tcp::handle::AdapterHandle,
    handshake: RsdHandshake,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) {
    unsafe {
        *out_adapter = Box::into_raw(Box::new(AdapterHandle(adapter)));
        *out_handshake = Box::into_raw(Box::new(RsdHandshakeHandle(handshake)));
    }
}

/// Creates a tunnel over USB via CoreDeviceProxy.
/// No need to stop remoted.
///
/// # Safety
/// All pointer arguments must be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_create_usb(
    lockdown_provider: *mut IdeviceProviderHandle,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) -> *mut IdeviceFfiError {
    if lockdown_provider.is_null() || out_adapter.is_null() || out_handshake.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let res = run_sync_local(async {
        let provider_ref: &dyn IdeviceProvider = unsafe { &*(*lockdown_provider).0 };
        let proxy = CoreDeviceProxy::connect(provider_ref).await?;
        let rsd_port = proxy.tunnel_info().server_rsd_port;
        let adapter = proxy
            .create_software_tunnel()
            .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
        let mut adapter = adapter.to_async_handle();
        let rsd_stream = adapter
            .connect(rsd_port)
            .await
            .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
        let handshake = RsdHandshake::new(rsd_stream).await?;
        Ok::<_, IdeviceError>((adapter, handshake))
    });

    match res {
        Ok((adapter, handshake)) => {
            write_result(adapter, handshake, out_adapter, out_handshake);
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Pairs via USB CoreDeviceProxy tunnel (no SIGSTOP needed).
///
/// For iOS, `pin_callback` can be NULL (defaults to "000000").
/// For Apple TV / Vision Pro, provide a callback returning the on-screen PIN.
/// The callback is synchronous and cannot be interrupted by a Tokio timeout;
/// this USB pairing operation has no end-to-end setup deadline. A failed call
/// may still have paired the device if it committed before a later error or lost
/// response; no new pairing-file handle is then written to `out_pairing_file`.
///
/// # Safety
/// All pointer arguments must be valid and non-null (except `pin_callback`/`pin_context`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_pair_usb(
    lockdown_provider: *mut IdeviceProviderHandle,
    hostname: *const c_char,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_pairing_file: *mut *mut RpPairingFileHandle,
) -> *mut IdeviceFfiError {
    if lockdown_provider.is_null() || hostname.is_null() || out_pairing_file.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let host = match unsafe { CStr::from_ptr(hostname) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let ctx = PinCtx(pin_context);

    let res = run_sync_local(async {
        use idevice::RemoteXpcClient;
        use idevice::remote_pairing::{RemotePairingClient, RpPairingFile};

        let provider_ref: &dyn IdeviceProvider = unsafe { &*(*lockdown_provider).0 };

        let proxy = CoreDeviceProxy::connect(provider_ref).await?;
        let rsd_port = proxy.tunnel_info().server_rsd_port;
        let adapter = proxy
            .create_software_tunnel()
            .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
        let mut adapter = adapter.to_async_handle();

        let rsd_stream = adapter
            .connect(rsd_port)
            .await
            .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
        let handshake = RsdHandshake::new(rsd_stream).await?;

        let ts = handshake
            .services
            .get("com.apple.internal.dt.coredevice.untrusted.tunnelservice")
            .ok_or(IdeviceError::ServiceNotFound)?;

        let ts_stream = adapter
            .connect(ts.port)
            .await
            .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
        let mut conn = RemoteXpcClient::new(ts_stream).await?;
        conn.do_handshake().await?;
        let _ = conn.recv_root().await?;

        let mut rpf = RpPairingFile::generate(&host);
        let mut rpc = RemotePairingClient::new(conn, &host);
        rpc.connect_with_options_fallible(&mut rpf, true, async || get_pin(pin_callback, &ctx))
            .await?;

        Ok::<_, IdeviceError>(rpf)
    });

    match res {
        Ok(rpf) => {
            unsafe { *out_pairing_file = Box::into_raw(Box::new(RpPairingFileHandle(rpf))) };
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Creates a tunnel over the network via RemoteXPC.
///
/// Use this when connecting to a device discovered via `_remoted._tcp` (RSD port).
/// The connection goes: RSD → find tunnel service → RemoteXPC → RPPairing → tunnel.
/// A 30-second Tokio deadline bounds asynchronous setup steps. The optional PIN
/// callback runs synchronously and cannot be interrupted, so total wall time may
/// exceed that deadline by the callback's duration.
///
/// Pairing-file changes are committed only after pair-verify or pair-setup
/// succeeds. If the device commits a new record before a timeout or lost response,
/// the original local file remains unchanged, but the peer may already have changed.
///
/// # Safety
/// All pointer arguments must be valid and non-null (except `pin_callback`/`pin_context`).
/// `pairing_file` is borrowed, not consumed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_create_remotexpc(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    hostname: *const c_char,
    pairing_file: *mut RpPairingFileHandle,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) -> *mut IdeviceFfiError {
    if addr.is_null()
        || hostname.is_null()
        || pairing_file.is_null()
        || out_adapter.is_null()
        || out_handshake.is_null()
    {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let socket_addr = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(a) => a,
        Err(e) => return ffi_err!(e),
    };
    let host = match unsafe { CStr::from_ptr(hostname) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let rpf = unsafe { &mut (*pairing_file).0 };
    let ctx = PinCtx(pin_context);

    let res = run_sync_local(run_with_timeout(TUNNEL_SETUP_TIMEOUT, || async {
        // RSD handshake to discover tunnel service
        let rsd_stream = run_global_timeout(|| tokio::net::TcpStream::connect(socket_addr))
            .await
            .map_err(|e| IdeviceError::InternalError(format!("RSD connect: {e}")))?;
        let rsd_handshake = RsdHandshake::new(rsd_stream).await?;

        let ts = rsd_handshake
            .services
            .get("com.apple.internal.dt.coredevice.untrusted.tunnelservice")
            .ok_or(IdeviceError::ServiceNotFound)?;

        // Connect to tunnel service via RemoteXPC
        let ts_addr = std::net::SocketAddr::new(socket_addr.ip(), ts.port);
        let ts_stream = run_global_timeout(|| tokio::net::TcpStream::connect(ts_addr))
            .await
            .map_err(|e| IdeviceError::InternalError(format!("tunnel service: {e}")))?;
        let mut conn = RemoteXpcClient::new(ts_stream).await?;
        conn.do_handshake().await?;
        let _ = conn.recv_root().await?;

        // RPPairing over RemoteXPC
        let mut rpc = RemotePairingClient::new(conn, &host);
        rpc.connect_with_options_fallible(rpf, true, async || get_pin(pin_callback, &ctx))
            .await?;

        finish_tunnel(&mut rpc, socket_addr, None).await
    }));

    match res {
        Ok((adapter, handshake)) => {
            write_result(adapter, handshake, out_adapter, out_handshake);
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Creates a tunnel over the network via raw RPPairing protocol.
///
/// Use this when connecting to a device discovered via `_remotepairing._tcp`.
/// The connection goes: direct TCP → RPPairing (JSON) → tunnel.
/// A 30-second Tokio deadline bounds asynchronous setup steps. The optional PIN
/// callback runs synchronously and cannot be interrupted, so total wall time may
/// exceed that deadline by the callback's duration.
///
/// The pairing file is updated only after pair-verify or pair-setup succeeds.
/// The device may already have committed pair-setup when a timeout or lost
/// response occurs; in that case the local record remains unchanged, but the
/// peer may have changed.
///
/// # Safety
/// All pointer arguments must be valid and non-null (except `pin_callback`/`pin_context`).
/// `pairing_file` is borrowed, not consumed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_create_rppairing(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    hostname: *const c_char,
    pairing_file: *mut RpPairingFileHandle,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) -> *mut IdeviceFfiError {
    unsafe {
        tunnel_create_rppairing_with_options(
            addr,
            addr_len,
            hostname,
            pairing_file,
            true,
            pin_callback,
            pin_context,
            out_adapter,
            out_handshake,
        )
    }
}

/// Creates a tunnel over the network via raw RPPairing protocol, with optional pairing fallback.
///
/// A 30-second Tokio deadline bounds asynchronous setup steps. The optional PIN
/// callback runs synchronously and cannot be interrupted, so total wall time may
/// exceed that deadline by the callback's duration.
///
/// Pairing-file changes are committed only after pair-verify or pair-setup
/// succeeds. A timeout or lost response may follow a pair-setup committed by the
/// device; the original local record is preserved, but the peer may have changed.
///
/// # Safety
/// All pointer arguments must be valid and non-null (except `pin_callback`/`pin_context`).
/// `pairing_file` is borrowed, not consumed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_create_rppairing_with_options(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    hostname: *const c_char,
    pairing_file: *mut RpPairingFileHandle,
    pair_if_needed: bool,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) -> *mut IdeviceFfiError {
    if addr.is_null()
        || hostname.is_null()
        || pairing_file.is_null()
        || out_adapter.is_null()
        || out_handshake.is_null()
    {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let socket_addr = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(a) => a,
        Err(e) => return ffi_err!(e),
    };
    let host = match unsafe { CStr::from_ptr(hostname) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let rpf = unsafe { &mut (*pairing_file).0 };
    let ctx = PinCtx(pin_context);

    let res = run_sync_local(create_rppairing_tunnel_with_timeout(
        socket_addr,
        &host,
        rpf,
        pair_if_needed,
        None,
        pin_callback,
        &ctx,
        TUNNEL_SETUP_TIMEOUT,
    ));

    match res {
        Ok((adapter, handshake)) => {
            write_result(adapter, handshake, out_adapter, out_handshake);
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// RPPairing variant that injects an authenticated, loopback-only SOCKS5
/// transport. The same proxy is used for the dynamically negotiated TLS-PSK
/// socket in `finish_tunnel`, not only for the initial port.
///
/// Uses the same 30-second asynchronous setup deadline and pairing-file commit
/// rules as `tunnel_create_rppairing_with_options`. A synchronous PIN callback
/// cannot be interrupted and may extend wall time beyond that deadline.
///
/// # Safety
/// Pointer requirements match `tunnel_create_rppairing_with_options`; the SOCKS
/// address and credentials must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_create_rppairing_with_socks5_options(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    hostname: *const c_char,
    pairing_file: *mut RpPairingFileHandle,
    pair_if_needed: bool,
    proxy_addr: *const c_char,
    proxy_port: u16,
    proxy_username: *const c_char,
    proxy_password: *const c_char,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_adapter: *mut *mut AdapterHandle,
    out_handshake: *mut *mut RsdHandshakeHandle,
) -> *mut IdeviceFfiError {
    if addr.is_null()
        || hostname.is_null()
        || pairing_file.is_null()
        || proxy_addr.is_null()
        || proxy_username.is_null()
        || proxy_password.is_null()
        || out_adapter.is_null()
        || out_handshake.is_null()
    {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let socket_addr = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(a) => a,
        Err(e) => return ffi_err!(e),
    };
    let host = match unsafe { CStr::from_ptr(hostname) }.to_str() {
        Ok(s) => s.to_owned(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let proxy_host = match unsafe { CStr::from_ptr(proxy_addr) }.to_str() {
        Ok(s) => s,
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let proxy_ip = match proxy_host.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        _ => {
            return ffi_err!(IdeviceError::InternalError(
                "SOCKS5 proxy must be a loopback IP literal".into()
            ));
        }
    };
    let username = match unsafe { CStr::from_ptr(proxy_username) }.to_str() {
        Ok(s) => s.to_owned(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let password = match unsafe { CStr::from_ptr(proxy_password) }.to_str() {
        Ok(s) => s.to_owned(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let proxy = match Socks5Proxy::new(
        std::net::SocketAddr::new(proxy_ip, proxy_port),
        username,
        password,
    ) {
        Ok(proxy) => proxy,
        Err(error) => return ffi_err!(error),
    };
    let rpf = unsafe { &mut (*pairing_file).0 };
    let ctx = PinCtx(pin_context);

    let res = run_sync_local(create_rppairing_tunnel_with_timeout(
        socket_addr,
        &host,
        rpf,
        pair_if_needed,
        Some(&proxy),
        pin_callback,
        &ctx,
        TUNNEL_SETUP_TIMEOUT,
    ));

    match res {
        Ok((adapter, handshake)) => {
            write_result(adapter, handshake, out_adapter, out_handshake);
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Probes the target through an authenticated loopback SOCKS5 proxy.
/// The same validation and transport helper is used by Remote Pairing.
///
/// # Safety
/// All address and credential pointers must be valid C strings; `addr` must
/// point to a valid socket address of `addr_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn idevice_tcp_probe_via_socks5(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    proxy_addr: *const c_char,
    proxy_port: u16,
    proxy_username: *const c_char,
    proxy_password: *const c_char,
) -> *mut IdeviceFfiError {
    if addr.is_null()
        || proxy_addr.is_null()
        || proxy_username.is_null()
        || proxy_password.is_null()
    {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }
    let target = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(address) => address,
        Err(error) => return ffi_err!(error),
    };
    let proxy_host = match unsafe { CStr::from_ptr(proxy_addr) }.to_str() {
        Ok(host) => host,
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let proxy_ip = match proxy_host.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        _ => {
            return ffi_err!(IdeviceError::InternalError(
                "SOCKS5 proxy must be a loopback IP literal".into()
            ));
        }
    };
    let username = match unsafe { CStr::from_ptr(proxy_username) }.to_str() {
        Ok(value) => value.to_owned(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let password = match unsafe { CStr::from_ptr(proxy_password) }.to_str() {
        Ok(value) => value.to_owned(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let proxy = match Socks5Proxy::new(
        std::net::SocketAddr::new(proxy_ip, proxy_port),
        username,
        password,
    ) {
        Ok(proxy) => proxy,
        Err(error) => return ffi_err!(error),
    };
    match run_sync_local(async {
        run_global_timeout(|| connect_tcp(target, Some(&proxy)))
            .await
            .map(drop)
    }) {
        Ok(()) => null_mut(),
        Err(error) => ffi_err!(error),
    }
}

/// Stable result codes for `idevice_tcp_probe_via_socks5_with_timeout`.
pub const IDEVICE_SOCKS5_PROBE_REACHABLE: i32 = 0;
pub const IDEVICE_SOCKS5_PROBE_ENDPOINT_UNREACHABLE: i32 = 1;
pub const IDEVICE_SOCKS5_PROBE_PROXY_UNAVAILABLE: i32 = 2;
pub const IDEVICE_SOCKS5_PROBE_PROXY_AUTH_FAILED: i32 = 3;
pub const IDEVICE_SOCKS5_PROBE_TIMED_OUT: i32 = 4;
pub const IDEVICE_SOCKS5_PROBE_TRANSPORT_FAILURE: i32 = 5;
pub const IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT: i32 = 6;

fn classify_socks5_probe_error(error: Socks5Error) -> i32 {
    match error {
        Socks5Error::ProxyServerUnreachable => IDEVICE_SOCKS5_PROBE_PROXY_UNAVAILABLE,
        Socks5Error::NoAcceptableAuthMethods
        | Socks5Error::UnknownAuthMethod
        | Socks5Error::InvalidAuthValues(_)
        | Socks5Error::PasswordAuthFailure(_)
        | Socks5Error::AuthorizationRequired
        | Socks5Error::IdentdAuthFailure
        | Socks5Error::InvalidUserIdAuthFailure => IDEVICE_SOCKS5_PROBE_PROXY_AUTH_FAILED,
        Socks5Error::GeneralSocksServerFailure
        | Socks5Error::ConnectionNotAllowedByRuleset
        | Socks5Error::NetworkUnreachable
        | Socks5Error::HostUnreachable
        | Socks5Error::ConnectionRefused
        | Socks5Error::TtlExpired
        | Socks5Error::UnknownError => IDEVICE_SOCKS5_PROBE_ENDPOINT_UNREACHABLE,
        Socks5Error::CommandNotSupported
        | Socks5Error::AddressTypeNotSupported
        | Socks5Error::InvalidResponseVersion
        | Socks5Error::InvalidReservedByte
        | Socks5Error::UnknownAddressType => IDEVICE_SOCKS5_PROBE_PROXY_UNAVAILABLE,
        Socks5Error::InvalidTargetAddress(_) | Socks5Error::ParseError(_) => {
            IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT
        }
        Socks5Error::Io(_) => IDEVICE_SOCKS5_PROBE_TRANSPORT_FAILURE,
    }
}

async fn probe_socks5_target(
    proxy: &Socks5Proxy,
    target: std::net::SocketAddr,
    timeout: Duration,
) -> i32 {
    match tokio::time::timeout(
        timeout,
        Socks5Stream::connect_with_password(
            proxy.endpoint,
            target,
            proxy.username.as_str(),
            proxy.password.as_str(),
        ),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            IDEVICE_SOCKS5_PROBE_REACHABLE
        }
        Ok(Err(error)) => classify_socks5_probe_error(error),
        Err(_) => IDEVICE_SOCKS5_PROBE_TIMED_OUT,
    }
}

/// Probes a target through loopback SOCKS5 with a per-call deadline.
///
/// The result distinguishes a refused/unreachable target from an unavailable
/// local proxy and a transient I/O failure. `timeout_ms` bounds the complete
/// SOCKS5 connection and authentication exchange.
///
/// # Safety
/// All pointer arguments must be valid; `addr` must point to a valid socket
/// address of `addr_len` bytes. `timeout_ms` must be greater than zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn idevice_tcp_probe_via_socks5_with_timeout(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    proxy_addr: *const c_char,
    proxy_port: u16,
    proxy_username: *const c_char,
    proxy_password: *const c_char,
    timeout_ms: u32,
) -> i32 {
    if addr.is_null()
        || proxy_addr.is_null()
        || proxy_username.is_null()
        || proxy_password.is_null()
        || timeout_ms == 0
    {
        return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT;
    }
    let target = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(address) => address,
        Err(_) => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };
    let proxy_host = match unsafe { CStr::from_ptr(proxy_addr) }.to_str() {
        Ok(host) => host,
        Err(_) => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };
    let proxy_ip = match proxy_host.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        _ => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };
    let username = match unsafe { CStr::from_ptr(proxy_username) }.to_str() {
        Ok(value) => value.to_owned(),
        Err(_) => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };
    let password = match unsafe { CStr::from_ptr(proxy_password) }.to_str() {
        Ok(value) => value.to_owned(),
        Err(_) => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };
    let proxy = match Socks5Proxy::new(
        std::net::SocketAddr::new(proxy_ip, proxy_port),
        username,
        password,
    ) {
        Ok(proxy) => proxy,
        Err(_) => return IDEVICE_SOCKS5_PROBE_INVALID_ARGUMENT,
    };

    run_sync_local(probe_socks5_target(
        &proxy,
        target,
        Duration::from_millis(u64::from(timeout_ms)),
    ))
}

/// Pairs with a device over the network via raw RPPairing, without creating a tunnel.
///
/// This is for tvOS.
///
/// On iOS `tunnel_create_rppairing` handles both halves on its own; this function
/// is only needed there if you want to pair and connect as separate steps.
///
/// # Arguments
/// * `addr` / `addr_len` - address of the pairing service to connect to.
/// * `hostname` - name this host presents to the device.
/// * `pairing_file` - borrowed, not consumed. Updated in place only after a
///   successful pair-verify/pair-setup. Pass a freshly generated file
///   (`rp_pairing_file_generate`) for a first-time pairing.
/// * `pin_callback` / `pin_context` - invoked synchronously to obtain the PIN
///   shown on the device. It cannot be interrupted. If `pin_callback` is NULL,
///   the default PIN is used; if a supplied callback returns NULL, pairing is
///   cancelled with `CanceledByUser`. The callback's string is copied before it
///   returns. This function has no end-to-end setup deadline; only the initial
///   TCP connect is bounded.
///   If a later protocol error or connection failure follows a remote pair-setup
///   commit, the unchanged local file is preserved while the device may have changed.
/// * `out_peer_device` - optional. If non-NULL, receives the paired device's
///   identity, which the caller must free with `rppairing_peer_device_free`. Only
///   written when a pair-setup actually ran; a successful pair-verify leaves it
///   NULL.
///
/// # Safety
/// All pointer arguments must be valid and non-null except `pin_callback`,
/// `pin_context`, and `out_peer_device`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rppairing_pair_network(
    addr: *const idevice_sockaddr,
    addr_len: idevice_socklen_t,
    hostname: *const c_char,
    pairing_file: *mut RpPairingFileHandle,
    pin_callback: Option<extern "C" fn(context: *mut c_void) -> *const c_char>,
    pin_context: *mut c_void,
    out_peer_device: *mut *mut RpPairingPeerDeviceC,
) -> *mut IdeviceFfiError {
    if addr.is_null() || hostname.is_null() || pairing_file.is_null() {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let socket_addr = match crate::util::c_socket_to_rust(addr as *const SockAddr, addr_len) {
        Ok(a) => a,
        Err(e) => return ffi_err!(e),
    };
    let host = match unsafe { CStr::from_ptr(hostname) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };
    let rpf = unsafe { &mut (*pairing_file).0 };
    let ctx = PinCtx(pin_context);

    let res = run_sync_local(async {
        let stream = run_global_timeout(|| tokio::net::TcpStream::connect(socket_addr))
            .await
            .map_err(|e| IdeviceError::InternalError(format!("connect: {e}")))?;
        let conn = RpPairingSocket::new(stream);

        let mut rpc = RemotePairingClient::new(conn, &host);
        rpc.connect_with_options_fallible(rpf, true, async || get_pin(pin_callback, &ctx))
            .await?;

        // Only present when a pair-setup ran; a successful pair-verify has none.
        Ok::<_, IdeviceError>(rpc.paired_peer_device().ok().map(peer_device_to_c))
    });

    match res {
        Ok(peer_device) => {
            if !out_peer_device.is_null() {
                unsafe {
                    *out_peer_device = match peer_device {
                        Some(p) => Box::into_raw(Box::new(p)),
                        None => null_mut(),
                    }
                };
            }
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

// This C callback is synchronous and runs inline on the dedicated pairing
// executor. A missing callback retains the documented default PIN; a supplied
// callback returning NULL means the user cancelled or did not provide a PIN.
fn get_pin(
    cb: Option<extern "C" fn(*mut c_void) -> *const c_char>,
    ctx: &PinCtx,
) -> Result<String, IdeviceError> {
    let Some(cb) = cb else {
        return Ok("000000".to_string());
    };
    let ptr = cb(ctx.0);
    if ptr.is_null() {
        return Err(IdeviceError::CanceledByUser);
    }
    let pin = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| IdeviceError::FfiInvalidString)?;
    Ok(pin.to_owned())
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::{
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    extern "C" fn missing_pin_callback(_context: *mut c_void) -> *const c_char {
        std::ptr::null()
    }

    #[test]
    fn absent_pin_callback_uses_default_but_null_result_cancels() {
        let context = PinCtx(std::ptr::null_mut());
        assert_eq!(get_pin(None, &context).unwrap(), "000000");
        assert!(matches!(
            get_pin(Some(missing_pin_callback), &context),
            Err(IdeviceError::CanceledByUser)
        ));
    }

    #[derive(Debug)]
    struct PendingReadTransport(Arc<AtomicBool>);

    impl Drop for PendingReadTransport {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for PendingReadTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PendingReadTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn socks_proxy_rejects_non_loopback_and_empty_credentials() {
        let remote = "192.0.2.1:1080".parse().unwrap();
        assert!(Socks5Proxy::new(remote, "tsnet".into(), "secret".into()).is_err());
        let local = "127.0.0.1:1080".parse().unwrap();
        assert!(Socks5Proxy::new(local, "tsnet".into(), String::new()).is_err());
    }

    #[test]
    fn socks5_probe_classifies_proxy_and_endpoint_failures_separately() {
        assert_eq!(
            classify_socks5_probe_error(Socks5Error::ProxyServerUnreachable),
            IDEVICE_SOCKS5_PROBE_PROXY_UNAVAILABLE
        );
        assert_eq!(
            classify_socks5_probe_error(Socks5Error::ConnectionRefused),
            IDEVICE_SOCKS5_PROBE_ENDPOINT_UNREACHABLE
        );
        assert_eq!(
            classify_socks5_probe_error(Socks5Error::PasswordAuthFailure(1)),
            IDEVICE_SOCKS5_PROBE_PROXY_AUTH_FAILED
        );
    }

    #[tokio::test]
    async fn socks5_probe_timeout_covers_the_proxy_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let proxy = Socks5Proxy::new(proxy_addr, "tsnet".into(), "secret".into()).unwrap();
        let target = "127.0.0.1:49152".parse().unwrap();

        let result = probe_socks5_target(&proxy, target, Duration::from_millis(25)).await;
        assert_eq!(result, IDEVICE_SOCKS5_PROBE_TIMED_OUT);
        server.abort();
    }

    #[tokio::test]
    async fn socks_proxy_authenticates_and_forwards_target_stream() {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target_listener.accept().await.unwrap();
            let mut payload = [0; 4];
            socket.read_exact(&mut payload).await.unwrap();
            socket.write_all(&payload).await.unwrap();
        });

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut greeting = [0; 4];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 2, 0, 2]);
            client.write_all(&[5, 2]).await.unwrap();

            let mut auth_head = [0; 2];
            client.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head[0], 1);
            let mut username = vec![0; auth_head[1] as usize];
            client.read_exact(&mut username).await.unwrap();
            let mut password_len = [0; 1];
            client.read_exact(&mut password_len).await.unwrap();
            let mut password = vec![0; password_len[0] as usize];
            client.read_exact(&mut password).await.unwrap();
            assert_eq!(username, b"tsnet");
            assert_eq!(password, b"test-secret");
            client.write_all(&[1, 0]).await.unwrap();

            let mut request = [0; 4];
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1]);
            let mut ip = [0; 4];
            client.read_exact(&mut ip).await.unwrap();
            let mut port = [0; 2];
            client.read_exact(&mut port).await.unwrap();
            let target = std::net::SocketAddr::from((ip, u16::from_be_bytes(port)));
            assert_eq!(target, target_addr);
            client
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
            tokio::io::copy_bidirectional(&mut client, &mut upstream)
                .await
                .unwrap();
        });

        let proxy = Socks5Proxy::new(proxy_addr, "tsnet".into(), "test-secret".into()).unwrap();
        let mut stream = connect_tcp(target_addr, Some(&proxy)).await.unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"test");
        drop(stream);
        target_task.await.unwrap();
        proxy_task.await.unwrap();
    }

    #[test]
    fn stalled_remote_pairing_returns_timeout_and_next_native_operation_runs() {
        use std::{
            io::{Read, Write},
            net::{Shutdown, TcpListener, TcpStream},
            sync::mpsc,
            thread,
            time::Duration,
        };

        let device_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let device_addr = device_listener.local_addr().unwrap();
        let (request_seen_tx, request_seen_rx) = mpsc::channel();
        let device_task = thread::spawn(move || {
            let (mut device, _) = device_listener.accept().unwrap();
            device
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = [0; 512];
            let count = device.read(&mut request).unwrap();
            assert!(count > 0, "expected the Remote Pairing request");
            request_seen_tx.send(()).unwrap();

            // The test peer deliberately never replies. The timeout must drop
            // the client stream, which releases this blocking read.
            let mut response = [0; 1];
            match device.read(&mut response) {
                Ok(0) | Err(_) => {}
                Ok(_) => panic!("the stalled peer unexpectedly received a reply"),
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = thread::spawn(move || {
            let (mut client, _) = proxy_listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut greeting = [0; 4];
            client.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 2, 0, 2]);
            client.write_all(&[5, 2]).unwrap();

            let mut auth_head = [0; 2];
            client.read_exact(&mut auth_head).unwrap();
            assert_eq!(auth_head[0], 1);
            let mut username = vec![0; auth_head[1] as usize];
            client.read_exact(&mut username).unwrap();
            let mut password_len = [0; 1];
            client.read_exact(&mut password_len).unwrap();
            let mut password = vec![0; password_len[0] as usize];
            client.read_exact(&mut password).unwrap();
            assert_eq!(username, b"tsnet");
            assert_eq!(password, b"test-secret");
            client.write_all(&[1, 0]).unwrap();

            let mut request = [0; 4];
            client.read_exact(&mut request).unwrap();
            assert_eq!(request, [5, 1, 0, 1]);
            let mut ip = [0; 4];
            client.read_exact(&mut ip).unwrap();
            let mut port = [0; 2];
            client.read_exact(&mut port).unwrap();
            let target = std::net::SocketAddr::from((ip, u16::from_be_bytes(port)));
            assert_eq!(target, device_addr);

            let upstream = TcpStream::connect(target).unwrap();
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();

            let mut client_to_device = client.try_clone().unwrap();
            let mut upstream_writer = upstream.try_clone().unwrap();
            let upload = thread::spawn(move || {
                let _ = std::io::copy(&mut client_to_device, &mut upstream_writer);
                let _ = upstream_writer.shutdown(Shutdown::Write);
            });
            let mut upstream_reader = upstream;
            let mut client_writer = client;
            let _ = std::io::copy(&mut upstream_reader, &mut client_writer);
            let _ = upload.join();
        });

        let proxy = Socks5Proxy::new(proxy_addr, "tsnet".into(), "test-secret".into()).unwrap();
        let mut pairing_file = RpPairingFile::generate("stalled-peer-test");
        let pin_context = PinCtx(null_mut());
        let result = run_sync_local(create_rppairing_tunnel_with_timeout(
            device_addr,
            "sidestore-test",
            &mut pairing_file,
            false,
            Some(&proxy),
            None,
            &pin_context,
            Duration::from_secs(1),
        ));

        assert!(matches!(result, Err(IdeviceError::Timeout)));
        request_seen_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the local device peer accepted the TCP connection and received RPPairing");

        // The synchronous native operation returned; a subsequent operation on
        // the same local FFI runtime is no longer stranded behind it.
        let next_operation = run_sync_local(async { Ok::<(), IdeviceError>(()) });
        assert!(next_operation.is_ok());

        device_task.join().unwrap();
        proxy_task.join().unwrap();
    }

    #[test]
    fn stalled_tls_psk_returns_timeout_and_closes_the_socket() {
        use std::{io::Read, net::TcpListener, sync::mpsc, thread, time::Duration};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (client_hello_seen_tx, client_hello_seen_rx) = mpsc::channel();
        let peer_task = thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut header = [0; 5];
            peer.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 0x16, "expected a TLS handshake record");
            let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut payload = vec![0; payload_len];
            peer.read_exact(&mut payload).unwrap();
            client_hello_seen_tx.send(()).unwrap();

            // No ServerHello: cancellation must close the owned TCP stream.
            let mut trailing = [0; 1];
            let _ = peer.read(&mut trailing);
        });

        let result = run_sync_local(run_with_timeout(Duration::from_secs(1), || async move {
            let stream = tokio::net::TcpStream::connect(address)
                .await
                .map_err(|error| IdeviceError::InternalError(error.to_string()))?;
            let _ =
                idevice::remote_pairing::connect_tls_psk_tunnel_native(stream, &[0x5a; 32]).await?;
            Ok::<(), IdeviceError>(())
        }));

        assert!(matches!(result, Err(IdeviceError::Timeout)));
        client_hello_seen_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the local TLS peer received ClientHello before stalling");
        peer_task.join().unwrap();
    }

    #[test]
    fn stalled_initial_rsd_connect_drops_the_unspawned_adapter() {
        use std::time::Duration;

        let dropped = Arc::new(AtomicBool::new(false));
        let observed_drop = Arc::clone(&dropped);
        let host_ip = "10.0.0.1".parse().unwrap();
        let peer_ip = "10.0.0.2".parse().unwrap();
        let result = run_sync_local(run_with_timeout(
            Duration::from_millis(100),
            || async move {
                let mut adapter = idevice::tcp::adapter::Adapter::new(
                    Box::new(PendingReadTransport(observed_drop)),
                    host_ip,
                    peer_ip,
                );
                let _ = establish_initial_rsd_handshake(&mut adapter, 62000).await?;
                Ok::<(), IdeviceError>(())
            },
        ));

        assert!(matches!(result, Err(IdeviceError::Timeout)));
        assert!(
            dropped.load(Ordering::SeqCst),
            "timeout must drop the adapter transport instead of leaving a background task"
        );
    }
}
