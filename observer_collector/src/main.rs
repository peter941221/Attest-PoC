use serde::Serialize;
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ProbeStatus {
    event_source: &'static str,
    available: bool,
    btf_available: bool,
    tracefs_readable: bool,
    bpf_object: String,
    bpf_object_available: bool,
    loader_ready: bool,
    reason: String,
}

fn configured_object_path() -> PathBuf {
    if let Some(path) = env::var_os("ZRO_BPF_OBJECT") {
        return PathBuf::from(path);
    }
    let executable = env::current_exe().unwrap_or_else(|_| PathBuf::from("zro-observer-collector"));
    let executable_dir = executable.parent().unwrap_or_else(|| Path::new("."));
    let candidates = [
        executable_dir.join("zro_observer.bpf.o"),
        executable_dir.join("../share/zro_observer.bpf.o"),
        PathBuf::from("/opt/zro-attest/share/zro_observer.bpf.o"),
    ];
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| executable_dir.join("zro_observer.bpf.o"))
}

fn probe() -> ProbeStatus {
    let btf_available = Path::new("/sys/kernel/btf/vmlinux").is_file();
    let tracefs_readable = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .any(|path| fs::read_dir(path).is_ok());
    let object_path = configured_object_path();
    let bpf_object_available = object_path.is_file();
    let available = cfg!(feature = "ebpf") && btf_available && bpf_object_available;
    let reason = if !cfg!(feature = "ebpf") {
        "collector built without ebpf feature".to_owned()
    } else if !btf_available {
        "kernel BTF is unavailable".to_owned()
    } else if !bpf_object_available {
        format!("BPF object is unavailable at {}", object_path.display())
    } else {
        "BPF object and kernel BTF are available; runtime attach still requires privileges"
            .to_owned()
    };
    ProbeStatus {
        event_source: "ebpf-co-re",
        available,
        btf_available,
        tracefs_readable,
        bpf_object: object_path.display().to_string(),
        bpf_object_available,
        loader_ready: false,
        reason,
    }
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    let length =
        u32::try_from(payload.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)
}

fn response_error(code: &str, message: impl Into<String>) -> Value {
    json!({"ok": false, "error_code": code, "error": message.into()})
}

#[cfg(feature = "ebpf")]
mod ebpf {
    use super::{configured_object_path, json, Value};
    use libbpf_rs::{MapCore, MapFlags, MapHandle, ObjectBuilder, RingBufferBuilder};
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};
    use std::env;
    use std::fs;
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const HEARTBEAT_TIMEOUT_NS: u64 = 5_000_000_000;
    const EVENT_CAPACITY: u64 = 4096;
    const DRAIN_WINDOW: Duration = Duration::from_millis(100);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObserverEvent {
        monotonic_ns: u64,
        value: u64,
        auxiliary: u64,
        pid: u32,
        parent_pid: u32,
        kind: u32,
        flags: u32,
        address_family: u32,
        remote_ipv4: u32,
        remote_port: u16,
        reserved: u16,
        remote_ipv6: [u8; 16],
    }

    struct ActiveRequest {
        request_id: String,
        request_digest: String,
        started_ns: u64,
        last_heartbeat_ns: u64,
        heartbeat_count: u64,
        next_sequence: u64,
        event_count: u64,
        pids: BTreeSet<u32>,
        dropped_reasons: BTreeSet<String>,
        overflow_count: u64,
        event_counts: BTreeMap<String, u64>,
        lost_events_at_begin: u64,
        stats_available_at_begin: bool,
    }

    struct RuntimeState {
        active: Option<ActiveRequest>,
        global_dropped_reasons: BTreeSet<String>,
        collector_version: String,
        kernel_release: String,
        btf_fingerprint: String,
        collector_binary_digest: String,
    }

    impl RuntimeState {
        fn new(
            collector_version: String,
            kernel_release: String,
            btf_fingerprint: String,
            collector_binary_digest: String,
        ) -> Self {
            Self {
                active: None,
                global_dropped_reasons: BTreeSet::new(),
                collector_version,
                kernel_release,
                btf_fingerprint,
                collector_binary_digest,
            }
        }

        fn mark_failure(&mut self, reason: &str) {
            self.global_dropped_reasons.insert(reason.to_owned());
            if let Some(active) = self.active.as_mut() {
                active.dropped_reasons.insert(reason.to_owned());
            }
        }

        fn begin(
            &mut self,
            request_id: String,
            request_digest: String,
            root_pid: u32,
            lost_events: Option<u64>,
        ) -> Result<(), String> {
            if self.active.is_some() {
                return Err("collector request already active".to_owned());
            }
            if request_id.is_empty() || request_digest.is_empty() || root_pid == 0 {
                return Err("invalid begin request".to_owned());
            }
            let timestamp = monotonic_ns()?;
            self.active = Some(ActiveRequest {
                request_id,
                request_digest,
                started_ns: timestamp,
                last_heartbeat_ns: timestamp,
                heartbeat_count: 0,
                next_sequence: 0,
                event_count: 0,
                pids: BTreeSet::from([root_pid]),
                dropped_reasons: self.global_dropped_reasons.clone(),
                overflow_count: 0,
                event_counts: BTreeMap::new(),
                lost_events_at_begin: lost_events.unwrap_or_default(),
                stats_available_at_begin: lost_events.is_some(),
            });
            Ok(())
        }

        fn heartbeat(&mut self) -> Result<(), String> {
            let timestamp = monotonic_ns()?;
            let active = self
                .active
                .as_mut()
                .ok_or_else(|| "collector request is not active".to_owned())?;
            if timestamp < active.last_heartbeat_ns {
                active.dropped_reasons.insert("clock_regression".to_owned());
            }
            active.last_heartbeat_ns = timestamp;
            active.heartbeat_count += 1;
            Ok(())
        }

        fn record_event(&mut self, event: ObserverEvent) {
            let Some(active) = self.active.as_mut() else {
                return;
            };
            if event.monotonic_ns < active.started_ns {
                active
                    .dropped_reasons
                    .insert("event_before_request".to_owned());
                return;
            }
            if !active.pids.contains(&event.pid) {
                active.dropped_reasons.insert("unowned_process".to_owned());
                return;
            }
            if active.event_count >= EVENT_CAPACITY {
                active.overflow_count += 1;
                active.dropped_reasons.insert("buffer_overflow".to_owned());
                return;
            }
            if event.kind == 1 && event.parent_pid != 0 && event.parent_pid != event.pid {
                active
                    .dropped_reasons
                    .insert("fork_parent_mismatch".to_owned());
                return;
            }
            if event.kind == 1 && event.value > 0 && event.value <= u32::MAX as u64 {
                active.pids.insert(event.value as u32);
            }
            let kind = match event.kind {
                1 => "process_fork",
                2 => "process_exec",
                3 => "process_exit",
                10 if event.flags & 0x3 != 0
                    || event.flags & 0x40 != 0
                    || event.flags & 0x200 != 0 =>
                {
                    "file_open_write_intent"
                }
                10 => "file_open",
                11 | 12 => "file_write",
                13 => "file_rename",
                14 => "file_unlink",
                20 => "network_connect",
                21 => "network_bind",
                22 => "network_listen",
                23 => "network_accept",
                _ => {
                    active
                        .dropped_reasons
                        .insert("unknown_event_kind".to_owned());
                    return;
                }
            };
            active.event_count += 1;
            active.next_sequence += 1;
            *active.event_counts.entry(kind.to_owned()).or_default() += 1;
            if event.kind == 20 && is_external_network(&event) {
                *active
                    .event_counts
                    .entry("external_connect".to_owned())
                    .or_default() += 1;
            }
        }

        fn finalize(
            &mut self,
            response_digest: String,
            lost_events: Option<u64>,
        ) -> Result<Value, String> {
            let timestamp = monotonic_ns()?;
            let mut active = self
                .active
                .take()
                .ok_or_else(|| "collector request is not active".to_owned())?;
            if timestamp.saturating_sub(active.last_heartbeat_ns) > HEARTBEAT_TIMEOUT_NS {
                active
                    .dropped_reasons
                    .insert("heartbeat_timeout".to_owned());
            }
            if active.stats_available_at_begin {
                if let Some(lost_events) = lost_events {
                    if lost_events > active.lost_events_at_begin {
                        active.overflow_count = active
                            .overflow_count
                            .saturating_add(lost_events - active.lost_events_at_begin);
                        active.dropped_reasons.insert("buffer_overflow".to_owned());
                    }
                } else {
                    active
                        .dropped_reasons
                        .insert("stats_unavailable".to_owned());
                }
            } else {
                active
                    .dropped_reasons
                    .insert("stats_unavailable".to_owned());
            }
            Ok(json!({
                "observer_version": "observer-envelope-v2",
                "request_id": active.request_id,
                "tracee_pid_set": active.pids.into_iter().collect::<Vec<_>>(),
                "monotonic_start": active.started_ns as f64 / 1_000_000_000.0,
                "monotonic_end": timestamp as f64 / 1_000_000_000.0,
                "sequence_start": 0,
                "sequence_end": active.next_sequence,
                "dropped_reasons": active.dropped_reasons.into_iter().collect::<Vec<_>>(),
                "coverage_scope": ["linux-request-v1"],
                "event_source": "ebpf-co-re",
                "heartbeat_count": active.heartbeat_count,
                "overflow_count": active.overflow_count,
                "collector_version": self.collector_version,
                "kernel_release": self.kernel_release,
                "btf_fingerprint": self.btf_fingerprint,
                "request_digest": active.request_digest,
                "response_digest": response_digest,
                "event_counts": active.event_counts,
                "collector_binary_digest": self.collector_binary_digest,
            }))
        }
    }

    pub struct EbpfRuntime {
        state: Arc<Mutex<RuntimeState>>,
        stats_map: MapHandle,
        stop: Arc<AtomicBool>,
        poll_thread: Option<JoinHandle<()>>,
    }

    impl EbpfRuntime {
        pub fn load(object_path: &Path) -> Result<Self, String> {
            if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
                return Err("kernel BTF is unavailable".to_owned());
            }
            let btf_fingerprint = digest_file(Path::new("/sys/kernel/btf/vmlinux"))?;
            let collector_binary_digest =
                digest_file(&env::current_exe().map_err(|error| error.to_string())?)?;
            let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_err(|error| error.to_string())?
                .trim()
                .to_owned();
            let mut builder = ObjectBuilder::default();
            let open_object = builder
                .open_file(object_path)
                .map_err(|error| format!("failed to open BPF object: {error}"))?;
            let object = Box::leak(Box::new(
                open_object
                    .load()
                    .map_err(|error| format!("failed to load BPF object: {error}"))?,
            ));
            let mut links = Vec::new();
            for program in object.progs_mut() {
                links.push(
                    program
                        .attach()
                        .map_err(|error| format!("failed to attach BPF program: {error}"))?,
                );
            }
            if links.is_empty() {
                return Err("BPF object contains no programs".to_owned());
            }
            let events_map = object
                .maps()
                .find(|map| map.name() == "events")
                .ok_or_else(|| "BPF object is missing events map".to_owned())?;
            let stats_map_ref = object
                .maps()
                .find(|map| map.name() == "stats")
                .ok_or_else(|| "BPF object is missing stats map".to_owned())?;
            let stats_map = MapHandle::try_from(&stats_map_ref)
                .map_err(|error| format!("failed to duplicate stats map: {error}"))?;
            let state = Arc::new(Mutex::new(RuntimeState::new(
                env!("CARGO_PKG_VERSION").to_owned(),
                kernel_release,
                btf_fingerprint,
                collector_binary_digest,
            )));
            let callback_state = Arc::clone(&state);
            let mut ring_buffer = RingBufferBuilder::new();
            ring_buffer
                .add(&events_map, move |data| {
                    if data.len() != std::mem::size_of::<ObserverEvent>() {
                        if let Ok(mut state) = callback_state.lock() {
                            state.mark_failure("malformed_event");
                        }
                        return 0;
                    }
                    let event =
                        unsafe { std::ptr::read_unaligned(data.as_ptr() as *const ObserverEvent) };
                    if let Ok(mut state) = callback_state.lock() {
                        state.record_event(event);
                    }
                    0
                })
                .map_err(|error| format!("failed to register ring buffer: {error}"))?;
            let ring_buffer = ring_buffer
                .build()
                .map_err(|error| format!("failed to build ring buffer: {error}"))?;
            let stop = Arc::new(AtomicBool::new(false));
            let poll_stop = Arc::clone(&stop);
            let poll_state = Arc::clone(&state);
            let poll_thread = thread::Builder::new()
                .name("zro-ebpf-ringbuf".to_owned())
                .spawn(move || {
                    let _links = links;
                    while !poll_stop.load(Ordering::Relaxed) {
                        if let Err(error) = ring_buffer.poll(Duration::from_millis(100)) {
                            if let Ok(mut state) = poll_state.lock() {
                                state.mark_failure("ring_buffer_poll_error");
                            }
                            eprintln!("zro collector ring buffer stopped: {error}");
                            break;
                        }
                    }
                })
                .map_err(|error| format!("failed to start ring buffer thread: {error}"))?;
            Ok(Self {
                state,
                stats_map,
                stop,
                poll_thread: Some(poll_thread),
            })
        }

        fn stats_counter(&self) -> Result<u64, String> {
            let raw = self
                .stats_map
                .lookup(&[0, 0, 0, 0], MapFlags::ANY)
                .map_err(|error| format!("failed to read BPF stats: {error}"))?
                .ok_or_else(|| "BPF stats counter is missing".to_owned())?;
            if raw.len() != std::mem::size_of::<u64>() {
                return Err("BPF stats counter has invalid size".to_owned());
            }
            Ok(u64::from_ne_bytes(
                raw.try_into().map_err(|_| "invalid BPF stats bytes")?,
            ))
        }

        pub fn handle(&self, message: &Value, peer_pid: Option<u32>) -> Value {
            let operation = message
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match operation {
                "begin" => {
                    let request_id = message
                        .get("request_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let request_digest = message
                        .get("request_digest")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let root_pid = message
                        .get("root_pid")
                        .and_then(Value::as_u64)
                        .and_then(|pid| u32::try_from(pid).ok())
                        .unwrap_or_default();
                    let lost_events = self.stats_counter().ok();
                    if peer_pid != Some(root_pid) {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "root_pid does not match Unix peer credentials",
                        );
                    }
                    match self.state.lock() {
                        Ok(mut state) => match state.begin(
                            request_id,
                            request_digest,
                            root_pid as u32,
                            lost_events,
                        ) {
                            Ok(()) => json!({"ok": true}),
                            Err(error) => super::response_error("OBSERVER_REJECTED", error),
                        },
                        Err(_) => super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "collector state is poisoned",
                        ),
                    }
                }
                "heartbeat" => match self.state.lock() {
                    Ok(mut state) => match state.heartbeat() {
                        Ok(()) => json!({"ok": true}),
                        Err(error) => super::response_error("OBSERVER_REJECTED", error),
                    },
                    Err(_) => {
                        super::response_error("OBSERVER_UNAVAILABLE", "collector state is poisoned")
                    }
                },
                "end" => {
                    thread::sleep(DRAIN_WINDOW);
                    let lost_events = self.stats_counter().ok();
                    match self.state.lock() {
                        Ok(mut state) => match state.finalize(
                            message
                                .get("response_digest")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            lost_events,
                        ) {
                            Ok(coverage) => json!({"ok": true, "coverage": coverage}),
                            Err(error) => super::response_error("OBSERVER_REJECTED", error),
                        },
                        Err(_) => super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "collector state is poisoned",
                        ),
                    }
                }
                _ => super::response_error("INVALID_OPERATION", "unsupported collector operation"),
            }
        }

        pub fn abort(&self) {
            if let Ok(mut state) = self.state.lock() {
                state.active = None;
            }
        }
    }

    impl Drop for EbpfRuntime {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.poll_thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn monotonic_ns() -> Result<u64, String> {
        let mut timestamp = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut timestamp) };
        if result != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok((timestamp.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(timestamp.tv_nsec as u64))
    }

    fn digest_file(path: &Path) -> Result<String, String> {
        let bytes = fs::read(path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let digest = Sha256::digest(bytes);
        let mut output = String::with_capacity(7 + digest.len() * 2);
        output.push_str("sha256:");
        for byte in digest {
            output.push_str(&format!("{byte:02x}"));
        }
        Ok(output)
    }

    fn is_external_network(event: &ObserverEvent) -> bool {
        match event.address_family {
            2 => {
                let address = event.remote_ipv4.to_ne_bytes();
                let private = address[0] == 10
                    || address[0] == 127
                    || (address[0] == 172 && (16..=31).contains(&address[1]))
                    || (address[0] == 192 && address[1] == 168)
                    || (address[0] == 169 && address[1] == 254);
                !private
            }
            10 => {
                let address = event.remote_ipv6;
                let loopback = address[..15].iter().all(|byte| *byte == 0) && address[15] == 1;
                let local =
                    address[0] & 0xfe == 0xfc || (address[0] == 0xfe && address[1] & 0xc0 == 0x80);
                !(loopback || local)
            }
            _ => true,
        }
    }

    pub fn load() -> Result<EbpfRuntime, String> {
        EbpfRuntime::load(&configured_object_path())
    }

    pub fn peer_pid(stream: &UnixStream) -> Result<u32, String> {
        use std::os::fd::AsRawFd;

        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut libc::ucred as *mut libc::c_void,
                &mut length,
            )
        };
        if result != 0 || length < std::mem::size_of::<libc::ucred>() as libc::socklen_t {
            return Err(io::Error::last_os_error().to_string());
        }
        u32::try_from(credentials.pid).map_err(|_| "Unix peer PID is invalid".to_owned())
    }
}

enum CollectorRuntime {
    Unavailable(String),
    #[cfg(feature = "ebpf")]
    Ready(ebpf::EbpfRuntime),
}

impl CollectorRuntime {
    fn status(&self) -> Value {
        let mut status = serde_json::to_value(probe()).unwrap_or_else(|_| json!({}));
        if let Some(object) = status.as_object_mut() {
            match self {
                CollectorRuntime::Unavailable(reason) => {
                    object.insert("loader_ready".to_owned(), Value::Bool(false));
                    object.insert("reason".to_owned(), Value::String(reason.clone()));
                }
                #[cfg(feature = "ebpf")]
                CollectorRuntime::Ready(_) => {
                    object.insert("loader_ready".to_owned(), Value::Bool(true));
                    object.insert("available".to_owned(), Value::Bool(true));
                    object.insert(
                        "reason".to_owned(),
                        Value::String(
                            "eBPF programs attached and ring buffer consumer is running".to_owned(),
                        ),
                    );
                }
            }
        }
        json!({"ok": true, "status": status})
    }

    fn handle(&self, message: &Value, peer_pid: Option<u32>) -> Value {
        #[cfg(not(feature = "ebpf"))]
        let _ = peer_pid;
        if message.get("operation").and_then(Value::as_str) == Some("status") {
            return self.status();
        }
        match self {
            CollectorRuntime::Unavailable(reason) => {
                response_error("OBSERVER_UNAVAILABLE", reason.clone())
            }
            #[cfg(feature = "ebpf")]
            CollectorRuntime::Ready(runtime) => runtime.handle(message, peer_pid),
        }
    }

    fn abort(&self) {
        #[cfg(feature = "ebpf")]
        if let CollectorRuntime::Ready(runtime) = self {
            runtime.abort();
        }
    }
}

fn serve(socket_path: &str) -> std::io::Result<()> {
    let _ = fs::remove_file(socket_path);
    if let Some(parent) = Path::new(socket_path).parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(feature = "ebpf")]
    let runtime = match ebpf::load() {
        Ok(runtime) => CollectorRuntime::Ready(runtime),
        Err(error) => {
            eprintln!("zro collector unavailable: {error}");
            CollectorRuntime::Unavailable(error)
        }
    };
    #[cfg(not(feature = "ebpf"))]
    let runtime = CollectorRuntime::Unavailable("collector built without ebpf feature".to_owned());
    for connection in listener.incoming() {
        let mut stream = connection?;
        #[cfg(feature = "ebpf")]
        let peer_pid = ebpf::peer_pid(&stream).ok();
        #[cfg(not(feature = "ebpf"))]
        let peer_pid = None;
        loop {
            let mut header = [0_u8; 4];
            if stream.read_exact(&mut header).is_err() {
                runtime.abort();
                break;
            }
            let length = u32::from_be_bytes(header) as usize;
            if length == 0 || length > MAX_FRAME_BYTES {
                write_frame(
                    &mut stream,
                    response_error("INVALID_FRAME", "frame exceeds capacity")
                        .to_string()
                        .as_bytes(),
                )?;
                runtime.abort();
                break;
            }
            let mut request = vec![0_u8; length];
            stream.read_exact(&mut request)?;
            let response = match serde_json::from_slice::<Value>(&request) {
                Err(_) => response_error("INVALID_FRAME", "request must be valid JSON"),
                Ok(value) if !value.is_object() => {
                    response_error("INVALID_FRAME", "request must be an object")
                }
                Ok(value) => runtime.handle(&value, peer_pid),
            };
            write_frame(&mut stream, response.to_string().as_bytes())?;
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let arguments: Vec<String> = env::args().collect();
    if let Some(socket_index) = arguments.iter().position(|value| value == "--socket") {
        let socket_path = arguments
            .get(socket_index + 1)
            .ok_or_else(|| std::io::Error::other("--socket requires a path"))?;
        return serve(socket_path);
    }
    println!("{}", serde_json::to_string(&probe()).unwrap());
    Ok(())
}
