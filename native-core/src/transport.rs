use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Condvar, Mutex, MutexGuard,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::crypto::{AeadSession, AEAD_NONCE_PREFIX_BYTES, AEAD_OVERHEAD, MAX_UDP_DATAGRAM};
use crate::fec::{self, MAX_PAYLOAD_BYTES};
use crate::jitter::{
    decode_input_event, encode_input_event, AssembledFrame, RingJitterBuffer, WireHeader,
    FLAG_END_OF_FRAME, FLAG_KEYFRAME, INPUT_EVENT_PAYLOAD_SIZE, MAX_FRAGMENTS_PER_FRAME,
    PROTOCOL_VERSION, TYPE_ACK_NACK, TYPE_AUDIO, TYPE_CONTROL_VOLUME, TYPE_FEC_PARITY,
    TYPE_INPUT_EVENT, TYPE_PING, TYPE_PLI_FIR, TYPE_PONG, TYPE_VIDEO,
};

const MAX_PENDING_PINGS: usize = 16;
const MAX_TX_QUEUE_FRAMES: usize = 2;

struct PendingTxFrame {
    frame_bytes: Vec<u8>,
    flags: u8,
    timestamp_us: i64,
    fec_group_size: u8,
}

#[derive(Default)]
struct TxQueueState {
    frames: VecDeque<PendingTxFrame>,
    stopped: bool,
}

#[derive(Default)]
pub struct TelemetryCounters {
    pub rtt_us: AtomicU64,
    pub packets_tx: AtomicU64,
    pub packets_rx: AtomicU64,
    pub fec_repairs: AtomicU64,
    pub dropped_frames: AtomicU64,
    pub pli_count: AtomicU64,
}

pub struct NativeTransport {
    running: Arc<AtomicBool>,
    socket: Arc<Mutex<Option<Arc<UdpSocket>>>>,
    socket_gen: Arc<AtomicU64>,
    peer_addr: Arc<Mutex<Option<SocketAddr>>>,
    expected_peer_ip: Arc<Mutex<Option<IpAddr>>>,
    session: Arc<Mutex<AeadSession>>,
    counters: Arc<TelemetryCounters>,
    seq_counter: Arc<AtomicU64>,
    frame_counter: Arc<AtomicU64>,
    fec_group_counter: Arc<AtomicU64>,
    start_instant: Instant,
    tx_queue: Arc<(Mutex<TxQueueState>, Condvar)>,
    rx_thread: Mutex<Option<JoinHandle<()>>>,
    tx_thread: Mutex<Option<JoinHandle<()>>>,
}

#[inline]
fn now_ms(start: &Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[inline]
fn now_us(start: &Instant) -> i64 {
    start.elapsed().as_micros() as i64
}

#[inline]
fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn seal_packet_in_place(
    session: &Mutex<AeadSession>,
    scratch: &mut [u8; MAX_UDP_DATAGRAM],
    hdr: &WireHeader,
    payload: &[u8],
) -> Option<usize> {
    let inner_len = hdr.encode_into(payload, &mut scratch[AEAD_NONCE_PREFIX_BYTES..])?;
    lock_or_recover(session).seal_in_place(scratch, inner_len)
}

#[cfg(unix)]
fn tune_udp_socket(sock: &UdpSocket) {
    let fd = sock.as_raw_fd();
    let buf_bytes: libc::c_int = 512 * 1024;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &buf_bytes as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &buf_bytes as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
}

#[cfg(not(unix))]
fn tune_udp_socket(sock: &UdpSocket) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
}

/// Binds a UDP socket with `SO_REUSEADDR` set BEFORE `bind()` so rebinding port 53515
/// succeeds cleanly across Wi-Fi/interface transitions without `EADDRINUSE`.
/// Parses `bind_spec` strictly as a numeric `SocketAddr` (never triggers DNS resolution).
#[cfg(unix)]
fn bind_udp_with_reuseaddr(bind_spec: &str) -> Result<UdpSocket, String> {
    let addr = bind_spec
        .trim()
        .parse::<SocketAddr>()
        .map_err(|e| format!("Invalid literal bind address {bind_spec}: {e}"))?;

    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };

    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(format!(
            "socket() failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let reuse: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &reuse as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let bind_res = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::bind(
                    fd,
                    &sin as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::bind(
                    fd,
                    &sin6 as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if bind_res != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(format!("UDP bind({bind_spec}) failed: {err}"));
    }

    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    tune_udp_socket(&sock);
    Ok(sock)
}

#[cfg(not(unix))]
fn bind_udp_with_reuseaddr(bind_spec: &str) -> Result<UdpSocket, String> {
    let addr = bind_spec
        .trim()
        .parse::<SocketAddr>()
        .map_err(|e| format!("Invalid literal bind address {bind_spec}: {e}"))?;
    let sock = UdpSocket::bind(addr).map_err(|e| format!("UDP bind({bind_spec}) failed: {e}"))?;
    tune_udp_socket(&sock);
    Ok(sock)
}

impl NativeTransport {
    pub fn new(
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        tx_prefix: [u8; 4],
        rx_prefix: [u8; 4],
    ) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            socket: Arc::new(Mutex::new(None)),
            socket_gen: Arc::new(AtomicU64::new(0)),
            peer_addr: Arc::new(Mutex::new(None)),
            expected_peer_ip: Arc::new(Mutex::new(None)),
            session: Arc::new(Mutex::new(AeadSession::new(
                &tx_key, &rx_key, tx_prefix, rx_prefix,
            ))),
            counters: Arc::new(TelemetryCounters::default()),
            seq_counter: Arc::new(AtomicU64::new(1)),
            frame_counter: Arc::new(AtomicU64::new(1)),
            fec_group_counter: Arc::new(AtomicU64::new(1)),
            start_instant: Instant::now(),
            tx_queue: Arc::new((Mutex::new(TxQueueState::default()), Condvar::new())),
            rx_thread: Mutex::new(None),
            tx_thread: Mutex::new(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn bind_and_start<F, A, P, I, V>(
        &self,
        local_bind: &str,
        remote_peer: Option<SocketAddr>,
        mut on_frame: F,
        mut on_audio: A,
        mut on_pli: P,
        mut on_input: I,
        mut on_volume: V,
    ) -> Result<(), String>
    where
        F: FnMut(AssembledFrame) + Send + 'static,
        A: FnMut(&[u8], u8, i64) + Send + 'static,
        P: FnMut() + Send + 'static,
        I: FnMut(u8, u16, u16) + Send + 'static,
        V: FnMut(u8) + Send + 'static,
    {
        self.stop_threads();

        let sock = Arc::new(bind_udp_with_reuseaddr(local_bind)?);
        *lock_or_recover(&self.socket) = Some(sock);
        self.socket_gen.fetch_add(1, Ordering::Release);
        self.set_remote_peer(remote_peer);
        {
            let (ref lock, _) = *self.tx_queue;
            let mut guard = lock_or_recover(lock);
            guard.frames.clear();
            guard.stopped = false;
        }
        self.running.store(true, Ordering::SeqCst);

        let tx_handle = {
            let running = Arc::clone(&self.running);
            let tx_queue = Arc::clone(&self.tx_queue);
            let socket_ref = Arc::clone(&self.socket);
            let peer_ref = Arc::clone(&self.peer_addr);
            let session_ref = Arc::clone(&self.session);
            let counters = Arc::clone(&self.counters);
            let seq_counter = Arc::clone(&self.seq_counter);
            let frame_counter = Arc::clone(&self.frame_counter);
            let fec_group_counter = Arc::clone(&self.fec_group_counter);
            thread::Builder::new()
                .name("sm-tx".into())
                .spawn(move || {
                    let mut scratch = [0u8; MAX_UDP_DATAGRAM];
                    let (ref lock, ref cvar) = *tx_queue;
                    loop {
                        let pending = {
                            let mut guard = lock_or_recover(lock);
                            while guard.frames.is_empty()
                                && !guard.stopped
                                && running.load(Ordering::Acquire)
                            {
                                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                            }
                            if guard.stopped || !running.load(Ordering::Acquire) {
                                break;
                            }
                            guard.frames.pop_front()
                        };
                        let Some(frame) = pending else {
                            continue;
                        };
                        let Some(peer) = *lock_or_recover(&peer_ref) else {
                            continue;
                        };
                        let Some(sock) = lock_or_recover(&socket_ref).as_ref().map(Arc::clone) else {
                            continue;
                        };
                        transmit_video_frame(
                            &sock,
                            peer,
                            &session_ref,
                            &counters,
                            &seq_counter,
                            &frame_counter,
                            &fec_group_counter,
                            &mut scratch,
                            &frame.frame_bytes,
                            frame.flags,
                            frame.timestamp_us,
                            frame.fec_group_size,
                        );
                    }
                })
                .map_err(|e| format!("failed to spawn sm-tx thread: {e}"))?
        };
        *lock_or_recover(&self.tx_thread) = Some(tx_handle);

        let running = Arc::clone(&self.running);
        let socket_ref = Arc::clone(&self.socket);
        let socket_gen_ref = Arc::clone(&self.socket_gen);
        let peer_ref = Arc::clone(&self.peer_addr);
        let expected_ip_ref = Arc::clone(&self.expected_peer_ip);
        let session_ref = Arc::clone(&self.session);
        let counters = Arc::clone(&self.counters);
        let seq_counter = Arc::clone(&self.seq_counter);

        let handle = thread::spawn(move || {
            let start_instant = Instant::now();
            let mut buf = [0u8; MAX_UDP_DATAGRAM];
            let mut tx_scratch = [0u8; MAX_UDP_DATAGRAM];
            let mut jitter = RingJitterBuffer::default();
            let mut last_ping = Instant::now();
            let mut pending_pings: VecDeque<(u32, Instant)> = VecDeque::with_capacity(MAX_PENDING_PINGS);
            let mut cached_gen = 0u64;
            let mut cached_sock: Option<Arc<UdpSocket>> = None;

            while running.load(Ordering::Acquire) {
                let current_gen = socket_gen_ref.load(Ordering::Acquire);
                if current_gen != cached_gen || cached_sock.is_none() {
                    cached_sock = lock_or_recover(&socket_ref).as_ref().map(Arc::clone);
                    cached_gen = current_gen;
                }
                let Some(ref sock) = cached_sock else {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                };

                match sock.recv_from(&mut buf) {
                    Ok((len, src)) => {
                        // Pre-AEAD structural and source-address sanity guards
                        if len <= AEAD_OVERHEAD
                            || len > MAX_UDP_DATAGRAM
                            || src.port() == 0
                            || src.ip().is_unspecified()
                            || src.ip().is_multicast()
                        {
                            continue;
                        }
                        if let Some(expected_ip) = *lock_or_recover(&expected_ip_ref) {
                            if src.ip() != expected_ip {
                                continue;
                            }
                        }

                        // Authenticate & decrypt FIRST (ChaCha20-Poly1305 + ReplayWindow)
                        // so authenticated peer roaming works while unauthenticated hijacking stays impossible.
                        let Some(plain) = lock_or_recover(&session_ref).open(&buf[..len]) else {
                            continue;
                        };
                        let Some((hdr, payload)) = WireHeader::decode(&plain) else {
                            continue;
                        };

                        counters.packets_rx.fetch_add(1, Ordering::Relaxed);
                        {
                            let mut peer_guard = lock_or_recover(&peer_ref);
                            if *peer_guard != Some(src) {
                                *peer_guard = Some(src);
                            }
                        }
                        let verified_peer = src;

                        let mono_ms = now_ms(&start_instant);
                        match hdr.pkt_type {
                            TYPE_PING => {
                                let pong_hdr = WireHeader {
                                    pkt_type: TYPE_PONG,
                                    ..hdr
                                };
                                if let Some(sealed_len) = seal_packet_in_place(
                                    &session_ref,
                                    &mut tx_scratch,
                                    &pong_hdr,
                                    payload,
                                ) {
                                    let _ = sock.send_to(&tx_scratch[..sealed_len], verified_peer);
                                }
                            }
                            TYPE_PONG => {
                                if let Some(pos) = pending_pings
                                    .iter()
                                    .position(|(seq, _)| *seq == hdr.seq_num)
                                {
                                    let (_, sent_at) = pending_pings.remove(pos).unwrap_or((0, Instant::now()));
                                    let rtt_us = sent_at.elapsed().as_micros() as u64;
                                    counters.rtt_us.store(rtt_us, Ordering::Relaxed);
                                }
                            }
                            TYPE_PLI_FIR => {
                                counters.pli_count.fetch_add(1, Ordering::Relaxed);
                                on_pli();
                            }
                            TYPE_ACK_NACK => {
                                if payload.len() >= 16 {
                                    let fec = u64::from_be_bytes([
                                        payload[0], payload[1], payload[2], payload[3],
                                        payload[4], payload[5], payload[6], payload[7],
                                    ]);
                                    let drops = u64::from_be_bytes([
                                        payload[8], payload[9], payload[10], payload[11],
                                        payload[12], payload[13], payload[14], payload[15],
                                    ]);
                                    counters.fec_repairs.fetch_max(fec, Ordering::Relaxed);
                                    counters.dropped_frames.fetch_max(drops, Ordering::Relaxed);
                                }
                            }
                            TYPE_AUDIO => {
                                if !payload.is_empty() {
                                    on_audio(payload, hdr.flags, hdr.timestamp_us);
                                }
                            }
                            TYPE_INPUT_EVENT => {
                                if let Some((action, norm_x, norm_y)) = decode_input_event(payload) {
                                    on_input(action, norm_x, norm_y);
                                }
                            }
                            TYPE_CONTROL_VOLUME => {
                                if payload.len() == 1 && payload[0] <= 100 {
                                    on_volume(payload[0]);
                                }
                            }
                            _ => {
                                let (maybe_frame, need_pli) = jitter.ingest(&hdr, payload, mono_ms);
                                counters
                                    .fec_repairs
                                    .store(jitter.fec_repairs, Ordering::Relaxed);
                                counters
                                    .dropped_frames
                                    .store(jitter.dropped_frames, Ordering::Relaxed);

                                if need_pli {
                                    let pli_seq = seq_counter.fetch_add(1, Ordering::Relaxed) as u32;
                                    let pli_hdr = WireHeader {
                                        version: PROTOCOL_VERSION,
                                        pkt_type: TYPE_PLI_FIR,
                                        flags: 0,
                                        fec_group_size: 0,
                                        seq_num: pli_seq,
                                        frame_id: hdr.frame_id,
                                        frag_index: 0,
                                        frag_count: 1,
                                        timestamp_us: now_us(&start_instant),
                                        fec_group_id: 0,
                                        payload_len: 0,
                                    };
                                    if let Some(sealed_len) = seal_packet_in_place(
                                        &session_ref,
                                        &mut tx_scratch,
                                        &pli_hdr,
                                        &[],
                                    ) {
                                        let _ = sock.send_to(&tx_scratch[..sealed_len], verified_peer);
                                    }
                                }
                                if let Some(frame) = maybe_frame {
                                    on_frame(frame);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::TimedOut {
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }

                if last_ping.elapsed() >= Duration::from_millis(500) {
                    last_ping = Instant::now();
                    if let Some(peer) = *lock_or_recover(&peer_ref) {
                        if peer.port() != 0 {
                        let ping_seq = seq_counter.fetch_add(1, Ordering::Relaxed) as u32;
                        let ping_hdr = WireHeader {
                            version: PROTOCOL_VERSION,
                            pkt_type: TYPE_PING,
                            flags: 0,
                            fec_group_size: 0,
                            seq_num: ping_seq,
                            frame_id: 0,
                            frag_index: 0,
                            frag_count: 1,
                            timestamp_us: now_us(&start_instant),
                            fec_group_id: 0,
                            payload_len: 0,
                        };
                        if let Some(sealed_len) =
                            seal_packet_in_place(&session_ref, &mut tx_scratch, &ping_hdr, &[])
                        {
                            if sock.send_to(&tx_scratch[..sealed_len], peer).is_ok() {
                                if pending_pings.len() >= MAX_PENDING_PINGS {
                                    pending_pings.pop_front();
                                }
                                pending_pings.push_back((ping_seq, Instant::now()));
                            }
                        }
                        }
                    }
                }
            }
        });

        *lock_or_recover(&self.rx_thread) = Some(handle);
        Ok(())
    }

    /// Rebinds the UDP socket seamlessly when Android's `NetworkCallback` reports a Wi-Fi blip
    /// or interface transition, preserving the active ChaCha20-Poly1305 session and sequence state.
    pub fn rebind_socket(
        &self,
        new_bind: &str,
        remote_peer: Option<SocketAddr>,
    ) -> Result<(), String> {
        let parsed_new = new_bind
            .trim()
            .parse::<SocketAddr>()
            .map_err(|e| format!("Invalid literal bind address {new_bind}: {e}"))?;

        let prev_port = {
            let mut sock_guard = lock_or_recover(&self.socket);
            let port = sock_guard
                .as_ref()
                .and_then(|s| s.local_addr().ok())
                .map(|a| a.port())
                .filter(|&p| p >= 1024);
            *sock_guard = None;
            self.socket_gen.fetch_add(1, Ordering::Release);
            port
        };

        let sock = if parsed_new.port() == 0 {
            if let Some(port) = prev_port {
                let preserved = SocketAddr::new(parsed_new.ip(), port).to_string();
                bind_udp_with_reuseaddr(&preserved)
                    .or_else(|_| bind_udp_with_reuseaddr(new_bind))?
            } else {
                bind_udp_with_reuseaddr(new_bind)?
            }
        } else {
            bind_udp_with_reuseaddr(new_bind)?
        };
        *lock_or_recover(&self.socket) = Some(Arc::new(sock));
        self.socket_gen.fetch_add(1, Ordering::Release);
        if remote_peer.is_some() {
            self.set_remote_peer(remote_peer);
        }
        Ok(())
    }

    fn set_remote_peer(&self, remote_peer: Option<SocketAddr>) {
        match remote_peer {
            Some(addr) if addr.port() == 0 => {
                *lock_or_recover(&self.expected_peer_ip) = Some(addr.ip());
                *lock_or_recover(&self.peer_addr) = None;
            }
            Some(addr) => {
                *lock_or_recover(&self.expected_peer_ip) = Some(addr.ip());
                *lock_or_recover(&self.peer_addr) = Some(addr);
            }
            None => {
                *lock_or_recover(&self.expected_peer_ip) = None;
                *lock_or_recover(&self.peer_addr) = None;
            }
        }
    }

    /// Sends periodic receiver telemetry (`fec_repairs`, `dropped_frames`) over `TYPE_ACK_NACK`.
    pub fn send_ack_nack(&self, fec_repairs: u64, dropped_frames: u64) -> Result<(), String> {
        let peer = (*lock_or_recover(&self.peer_addr)).ok_or("no remote peer")?;
        let sock = lock_or_recover(&self.socket)
            .as_ref()
            .map(Arc::clone)
            .ok_or("socket not bound")?;

        let mut payload = [0u8; 16];
        payload[0..8].copy_from_slice(&fec_repairs.to_be_bytes());
        payload[8..16].copy_from_slice(&dropped_frames.to_be_bytes());

        let hdr = WireHeader {
            version: PROTOCOL_VERSION,
            pkt_type: TYPE_ACK_NACK,
            flags: 0,
            fec_group_size: 0,
            seq_num: self.seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
            frame_id: 0,
            frag_index: 0,
            frag_count: 1,
            timestamp_us: 0,
            fec_group_id: 0,
            payload_len: 16,
        };
        let mut scratch = [0u8; MAX_UDP_DATAGRAM];
        if let Some(sealed_len) =
            seal_packet_in_place(&self.session, &mut scratch, &hdr, &payload)
        {
            let _ = sock.send_to(&scratch[..sealed_len], peer);
            self.counters.packets_tx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Encrypts and transmits a 12-byte presentation laser-pointer event (`TYPE_INPUT_EVENT`).
    pub fn send_input_event(&self, action: u8, norm_x: u16, norm_y: u16) -> Result<(), String> {
        let ts_ms = (self.start_instant.elapsed().as_millis() & 0xFFFF_FFFF) as u32;
        let payload = encode_input_event(action, norm_x, norm_y, ts_ms)
            .ok_or_else(|| "invalid input event action".to_string())?;
        let peer = (*lock_or_recover(&self.peer_addr)).ok_or("no remote peer")?;
        let sock = lock_or_recover(&self.socket)
            .as_ref()
            .map(Arc::clone)
            .ok_or("socket not bound")?;

        let hdr = WireHeader {
            version: PROTOCOL_VERSION,
            pkt_type: TYPE_INPUT_EVENT,
            flags: 0,
            fec_group_size: 0,
            seq_num: self.seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
            frame_id: 0,
            frag_index: 0,
            frag_count: 1,
            timestamp_us: now_us(&self.start_instant),
            fec_group_id: 0,
            payload_len: INPUT_EVENT_PAYLOAD_SIZE as u16,
        };
        let mut scratch = [0u8; MAX_UDP_DATAGRAM];
        if let Some(sealed_len) =
            seal_packet_in_place(&self.session, &mut scratch, &hdr, &payload)
        {
            let _ = sock.send_to(&scratch[..sealed_len], peer);
            self.counters.packets_tx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Encrypts and transmits a 1-byte remote volume control command (`TYPE_CONTROL_VOLUME`).
    pub fn send_control_volume(&self, volume_pct: u8) -> Result<(), String> {
        let peer = (*lock_or_recover(&self.peer_addr)).ok_or("no remote peer")?;
        let sock = lock_or_recover(&self.socket)
            .as_ref()
            .map(Arc::clone)
            .ok_or("socket not bound")?;

        let payload = [volume_pct.min(100)];
        let hdr = WireHeader {
            version: PROTOCOL_VERSION,
            pkt_type: TYPE_CONTROL_VOLUME,
            flags: 0,
            fec_group_size: 0,
            seq_num: self.seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
            frame_id: 0,
            frag_index: 0,
            frag_count: 1,
            timestamp_us: now_us(&self.start_instant),
            fec_group_id: 0,
            payload_len: 1,
        };
        let mut scratch = [0u8; MAX_UDP_DATAGRAM];
        if let Some(sealed_len) =
            seal_packet_in_place(&self.session, &mut scratch, &hdr, &payload)
        {
            let _ = sock.send_to(&scratch[..sealed_len], peer);
            self.counters.packets_tx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Encrypts and transmits an MTU-bounded audio frame (`TYPE_AUDIO`).
    pub fn send_audio_frame(
        &self,
        audio_bytes: &[u8],
        flags: u8,
        timestamp_us: i64,
    ) -> Result<(), String> {
        if audio_bytes.is_empty() || audio_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err("audio frame empty or exceeds MTU payload budget".into());
        }
        let peer = (*lock_or_recover(&self.peer_addr)).ok_or("no remote peer")?;
        let sock = lock_or_recover(&self.socket)
            .as_ref()
            .map(Arc::clone)
            .ok_or("socket not bound")?;

        let frame_id = self.frame_counter.fetch_add(1, Ordering::Relaxed) as u32;
        let hdr = WireHeader {
            version: PROTOCOL_VERSION,
            pkt_type: TYPE_AUDIO,
            flags: flags | FLAG_END_OF_FRAME,
            fec_group_size: 0,
            seq_num: self.seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
            frame_id,
            frag_index: 0,
            frag_count: 1,
            timestamp_us,
            fec_group_id: 0,
            payload_len: audio_bytes.len() as u16,
        };
        let mut scratch = [0u8; MAX_UDP_DATAGRAM];
        if let Some(sealed_len) =
            seal_packet_in_place(&self.session, &mut scratch, &hdr, audio_bytes)
        {
            let _ = sock.send_to(&scratch[..sealed_len], peer);
            self.counters.packets_tx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Enqueues an encoded video NAL frame for non-blocking fragmentation, FEC, encryption,
    /// and UDP transmission on the dedicated `sm-tx` background thread.
    ///
    /// If the 2-frame queue is already full, drops the oldest non-keyframe frame before
    /// fragmenting/encrypting so `MediaCodec` never stalls and stale frames never accumulate.
    pub fn send_video_frame(
        &self,
        frame_bytes: &[u8],
        flags: u8,
        timestamp_us: i64,
        fec_group_size: u8,
    ) -> Result<(), String> {
        if frame_bytes.is_empty() {
            return Err("empty video frame".into());
        }
        if lock_or_recover(&self.peer_addr).is_none() {
            return Err("no remote peer".into());
        }
        if lock_or_recover(&self.socket).is_none() {
            return Err("socket not bound".into());
        }

        let frag_count = frame_bytes.len().div_ceil(MAX_PAYLOAD_BYTES);
        if frag_count == 0 || frag_count > MAX_FRAGMENTS_PER_FRAME as usize {
            return Err("frame exceeds max fragments".into());
        }

        let (ref lock, ref cvar) = *self.tx_queue;
        {
            let mut guard = lock_or_recover(lock);
            if guard.stopped {
                return Err("transport stopped".into());
            }
            while guard.frames.len() >= MAX_TX_QUEUE_FRAMES {
                if let Some(pos) = guard
                    .frames
                    .iter()
                    .position(|f| (f.flags & FLAG_KEYFRAME) == 0)
                {
                    guard.frames.remove(pos);
                } else {
                    guard.frames.pop_front();
                }
                self.counters.dropped_frames.fetch_add(1, Ordering::Relaxed);
            }
            guard.frames.push_back(PendingTxFrame {
                frame_bytes: frame_bytes.to_vec(),
                flags,
                timestamp_us,
                fec_group_size,
            });
        }
        cvar.notify_one();
        Ok(())
    }

    pub fn telemetry_snapshot(&self) -> [u64; 6] {
        [
            self.counters.rtt_us.load(Ordering::Relaxed),
            self.counters.packets_tx.load(Ordering::Relaxed),
            self.counters.packets_rx.load(Ordering::Relaxed),
            self.counters.fec_repairs.load(Ordering::Relaxed),
            self.counters.dropped_frames.load(Ordering::Relaxed),
            self.counters.pli_count.load(Ordering::Relaxed),
        ]
    }

    fn stop_threads(&self) {
        self.running.store(false, Ordering::SeqCst);
        {
            let (ref lock, ref cvar) = *self.tx_queue;
            let mut guard = lock_or_recover(lock);
            guard.stopped = true;
            guard.frames.clear();
            cvar.notify_all();
        }
        if let Some(handle) = lock_or_recover(&self.tx_thread).take() {
            let _ = handle.join();
        }
        if let Some(handle) = lock_or_recover(&self.rx_thread).take() {
            let _ = handle.join();
        }
    }

    pub fn stop(&self) {
        self.stop_threads();
        *lock_or_recover(&self.socket) = None;
        self.socket_gen.fetch_add(1, Ordering::Release);
        *lock_or_recover(&self.peer_addr) = None;
        *lock_or_recover(&self.expected_peer_ip) = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn transmit_video_frame(
    sock: &UdpSocket,
    peer: SocketAddr,
    session: &Mutex<AeadSession>,
    counters: &TelemetryCounters,
    seq_counter: &AtomicU64,
    frame_counter: &AtomicU64,
    fec_group_counter: &AtomicU64,
    scratch: &mut [u8; MAX_UDP_DATAGRAM],
    frame_bytes: &[u8],
    flags: u8,
    timestamp_us: i64,
    fec_group_size: u8,
) {
    let frag_count = frame_bytes.len().div_ceil(MAX_PAYLOAD_BYTES);
    if frag_count == 0 || frag_count > MAX_FRAGMENTS_PER_FRAME as usize {
        return;
    }

    let frame_id = frame_counter.fetch_add(1, Ordering::Relaxed) as u32;
    let group_size = if fec_group_size == 0 {
        frag_count
    } else {
        fec_group_size as usize
    };

    let mut start_idx = 0usize;
    while start_idx < frag_count {
        let end_idx = frag_count.min(start_idx + group_size);
        let group_id = (fec_group_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let mut group_slices: Vec<&[u8]> = Vec::with_capacity(end_idx - start_idx);

        for idx in start_idx..end_idx {
            let b_start = idx * MAX_PAYLOAD_BYTES;
            let b_end = (b_start + MAX_PAYLOAD_BYTES).min(frame_bytes.len());
            let slice = &frame_bytes[b_start..b_end];
            group_slices.push(slice);

            let pkt_flags = if idx + 1 == frag_count {
                flags | FLAG_END_OF_FRAME
            } else {
                flags
            };
            let hdr = WireHeader {
                version: PROTOCOL_VERSION,
                pkt_type: TYPE_VIDEO,
                flags: pkt_flags,
                fec_group_size,
                seq_num: seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
                frame_id,
                frag_index: idx as u16,
                frag_count: frag_count as u16,
                timestamp_us,
                fec_group_id: group_id,
                payload_len: slice.len() as u16,
            };
            if let Some(sealed_len) = seal_packet_in_place(session, scratch, &hdr, slice) {
                let _ = sock.send_to(&scratch[..sealed_len], peer);
                counters.packets_tx.fetch_add(1, Ordering::Relaxed);
            }
        }

        if fec_group_size > 0 {
            if let Some(parity) = fec::encode_parity(&group_slices) {
                let parity_hdr = WireHeader {
                    version: PROTOCOL_VERSION,
                    pkt_type: TYPE_FEC_PARITY,
                    flags: 0,
                    fec_group_size,
                    seq_num: seq_counter.fetch_add(1, Ordering::Relaxed) as u32,
                    frame_id,
                    frag_index: 0,
                    frag_count: 1,
                    timestamp_us,
                    fec_group_id: group_id,
                    payload_len: parity.len() as u16,
                };
                if let Some(sealed_len) =
                    seal_packet_in_place(session, scratch, &parity_hdr, &parity)
                {
                    let _ = sock.send_to(&scratch[..sealed_len], peer);
                    counters.packets_tx.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        start_idx = end_idx;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn control_volume_round_trip_and_clamp() {
        let tx_key = [0x11u8; 32];
        let rx_key = [0x22u8; 32];
        let tx_pref = [1u8, 2, 3, 4];
        let rx_pref = [5u8, 6, 7, 8];

        let sender = NativeTransport::new(tx_key, rx_key, tx_pref, rx_pref);
        let receiver = NativeTransport::new(rx_key, tx_key, rx_pref, tx_pref);

        let (vol_tx, vol_rx) = mpsc::channel();
        receiver
            .bind_and_start(
                "127.0.0.1:0",
                None,
                |_| {},
                |_, _, _| {},
                || {},
                |_, _, _| {},
                move |vol| {
                    let _ = vol_tx.send(vol);
                },
            )
            .expect("receiver bind");
        let rx_addr = lock_or_recover(&receiver.socket)
            .as_ref()
            .unwrap()
            .local_addr()
            .unwrap();

        sender
            .bind_and_start(
                "127.0.0.1:0",
                Some(rx_addr),
                |_| {},
                |_, _, _| {},
                || {},
                |_, _, _| {},
                |_| {},
            )
            .expect("sender bind");

        sender.send_control_volume(73).expect("send 73");
        assert_eq!(vol_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 73);

        sender.send_control_volume(150).expect("send clamped 100");
        assert_eq!(vol_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 100);

        sender.stop();
        receiver.stop();
    }

    #[test]
    fn tx_queue_drops_oldest_non_keyframe_when_full() {
        let t = NativeTransport::new([0x33u8; 32], [0x44u8; 32], [1, 2, 3, 4], [5, 6, 7, 8]);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = sock.local_addr().unwrap();
        *lock_or_recover(&t.socket) = Some(Arc::new(sock));
        t.set_remote_peer(Some(peer));

        // Enqueue without starting sm-tx thread so queue fills deterministically:
        // [keyframe, delta1] -> enqueue delta2 -> drops delta1, keeps [keyframe, delta2]
        t.send_video_frame(&[1], FLAG_KEYFRAME, 100, 0).unwrap();
        t.send_video_frame(&[2], 0, 200, 0).unwrap();
        t.send_video_frame(&[3], 0, 300, 0).unwrap();

        let (ref lock, _) = *t.tx_queue;
        let guard = lock_or_recover(lock);
        assert_eq!(guard.frames.len(), 2);
        assert_eq!(guard.frames[0].frame_bytes, vec![1]);
        assert_eq!(guard.frames[1].frame_bytes, vec![3]);
        assert_eq!(t.counters.dropped_frames.load(Ordering::Relaxed), 1);
    }
}
