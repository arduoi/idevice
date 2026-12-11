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

use idevice::RemoteXpcClient;
use idevice::remote_pairing::{RemotePairingClient, RpPairingSocket};
use idevice::{
    IdeviceError, IdeviceService, core_device_proxy::CoreDeviceProxy, provider::IdeviceProvider,
    rsd::RsdHandshake,
};

use crate::core_device_proxy::AdapterHandle;
use crate::rp_pairing_file::{RpPairingFileHandle, RpPairingPeerDeviceC, peer_device_to_c};
use crate::rsd::RsdHandshakeHandle;
use crate::run_global_timeout;
use crate::util::{SockAddr, idevice_sockaddr, idevice_socklen_t};
use crate::{IdeviceFfiError, ffi_err, provider::IdeviceProviderHandle, run_sync_local};
use tokio_socks::tcp::Socks5Stream;

struct PinCtx(*mut c_void);
unsafe impl Send for PinCtx {}
unsafe impl Sync for PinCtx {}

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
        .map_err(|e| IdeviceError::InternalError(format!("TLS tunnel: {e}")))?;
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
    let mut adapter = adapter.to_async_handle();

    let rsd_stream = adapter
        .connect(rsd_port)
        .await
        .map_err(|e| IdeviceError::InternalError(format!("{e}")))?;
    let handshake = RsdHandshake::new(rsd_stream).await?;

    Ok((adapter, handshake))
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
        rpc.connect(&mut rpf, async || get_pin(pin_callback, &ctx))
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

    let res = run_sync_local(async {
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
        rpc.connect(rpf, async || get_pin(pin_callback, &ctx))
            .await?;

        finish_tunnel(&mut rpc, socket_addr, None).await
    });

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
///
/// `pairing_file` is used for pair-verify. If verification fails (typically
/// because the device has never been paired with this host) a full pair-setup
/// runs on the same connection and `pairing_file` is updated in place, so the
/// caller should persist it afterwards regardless of whether it was freshly
/// generated.
///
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

    let res = run_sync_local(async {
        // Connect directly and use raw RPPairing protocol
        let stream = run_global_timeout(|| tokio::net::TcpStream::connect(socket_addr))
            .await
            .map_err(|e| IdeviceError::InternalError(format!("connect: {e}")))?;
        let conn = RpPairingSocket::new(stream);

        let mut rpc = RemotePairingClient::new(conn, &host);
        rpc.connect_with_options(rpf, pair_if_needed, async || get_pin(pin_callback, &ctx))
            .await?;

        finish_tunnel(&mut rpc, socket_addr, None).await
    });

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

    let res = run_sync_local(async {
        let stream = run_global_timeout(|| connect_tcp(socket_addr, Some(&proxy)))
            .await
            .map_err(|e| IdeviceError::InternalError(format!("Remote Pairing: {e}")))?;
        let conn = RpPairingSocket::new(stream);
        let mut rpc = RemotePairingClient::new(conn, &host);
        rpc.connect_with_options(rpf, pair_if_needed, async || get_pin(pin_callback, &ctx))
            .await?;
        finish_tunnel(&mut rpc, socket_addr, Some(&proxy)).await
    });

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
/// * `pairing_file` - borrowed, not consumed. Updated in place on success. Pass a
///   freshly generated file (`rp_pairing_file_generate`) for a first-time pairing.
/// * `pin_callback` / `pin_context` - invoked to obtain the PIN shown on the
///   device. May be `NULL`.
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
        rpc.connect(rpf, async || get_pin(pin_callback, &ctx))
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

fn get_pin(cb: Option<extern "C" fn(*mut c_void) -> *const c_char>, ctx: &PinCtx) -> String {
    if let Some(cb) = cb {
        let ptr = cb(ctx.0);
        if !ptr.is_null()
            && let Ok(s) = unsafe { CStr::from_ptr(ptr) }.to_str()
        {
            return s.to_string();
        }
    }
    "000000".to_string()
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn socks_proxy_rejects_non_loopback_and_empty_credentials() {
        let remote = "192.0.2.1:1080".parse().unwrap();
        assert!(Socks5Proxy::new(remote, "tsnet".into(), "secret".into()).is_err());
        let local = "127.0.0.1:1080".parse().unwrap();
        assert!(Socks5Proxy::new(local, "tsnet".into(), String::new()).is_err());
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
}
