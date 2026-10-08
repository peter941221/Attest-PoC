use serde::Serialize;
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

const MAX_FRAME_BYTES: usize = 64 * 1024;

#[cfg(feature = "ebpf")]
mod netlink_guard;

#[derive(Serialize)]
struct ProbeStatus {
    event_source: &'static str,
    available: bool,
    capability_available: bool,
    btf_available: bool,
    tracefs_readable: bool,
    bpf_object: String,
    bpf_object_available: bool,
    loader_ready: bool,
    worker_ready: bool,
    production_usable: bool,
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
    let capability_available = cfg!(feature = "ebpf") && btf_available && bpf_object_available;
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
        available: false,
        capability_available,
        btf_available,
        tracefs_readable,
        bpf_object: object_path.display().to_string(),
        bpf_object_available,
        loader_ready: false,
        worker_ready: false,
        production_usable: false,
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
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    const HEARTBEAT_TIMEOUT_NS: u64 = 5_000_000_000;
    const EVENT_CAPACITY: u64 = 4096;
    const BOUNDARY_TIMEOUT: Duration = Duration::from_secs(2);

    pub struct WorkerSupervisor {
        child: Mutex<Child>,
        pidfd: OwnedFd,
        pid: u32,
        start_time: u64,
        generation: String,
        network: NetworkIsolation,
        netlink_guard: Option<super::netlink_guard::NetlinkGuard>,
    }

    #[derive(Clone)]
    struct NetworkIsolation {
        namespace_inode: u64,
        host_namespace_inode: u64,
    }

    impl NetworkIsolation {
        fn inspect() -> Result<Self, String> {
            let host_namespace_inode = env::var("ZRO_HOST_NETNS_INODE")
                .map_err(|_| "trusted ZRO_HOST_NETNS_INODE is required")?
                .parse::<u64>()
                .map_err(|_| "invalid host network namespace inode")?;
            let namespace_inode = fs::metadata("/proc/self/ns/net")
                .map_err(|error| error.to_string())?
                .ino();
            let isolation = Self {
                namespace_inode,
                host_namespace_inode,
            };
            isolation.validate()?;
            Ok(isolation)
        }

        fn validate(&self) -> Result<(), String> {
            if self.namespace_inode == 0
                || self.host_namespace_inode == 0
                || self.namespace_inode == self.host_namespace_inode
            {
                return Err("collector must run in a private network namespace".into());
            }
            if fs::metadata("/proc/self/ns/net")
                .map_err(|error| error.to_string())?
                .ino()
                != self.namespace_inode
            {
                return Err("collector network namespace changed".into());
            }
            let devices =
                fs::read_to_string("/proc/self/net/dev").map_err(|error| error.to_string())?;
            let interfaces: Vec<&str> = devices
                .lines()
                .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
                .collect();
            if interfaces != ["lo"] {
                return Err("private network has non-loopback interfaces".into());
            }
            for (path, header) in [
                ("/proc/self/net/route", true),
                ("/proc/self/net/ipv6_route", false),
            ] {
                let routes = fs::read_to_string(path).map_err(|error| error.to_string())?;
                for line in routes.lines().skip(usize::from(header)) {
                    let interface = if header {
                        line.split_whitespace().next()
                    } else {
                        line.split_whitespace().last()
                    };
                    if interface.is_some_and(|name| name != "lo") {
                        return Err("private network has a non-loopback route".into());
                    }
                }
            }
            Ok(())
        }

        fn evidence(&self) -> Value {
            json!({"version":"private-loopback-v1", "namespace_inode":self.namespace_inode,
                "host_namespace_inode":self.host_namespace_inode, "interfaces":["lo"],
                "non_loopback_routes":0, "inherited_fds_closed":true})
        }
    }

    impl WorkerSupervisor {
        fn launch() -> Result<Option<Arc<Self>>, String> {
            let Some(command_json) = env::var_os("ZRO_WORKER_COMMAND") else {
                return Ok(None);
            };
            let network = NetworkIsolation::inspect()?;
            let netlink_guard = env::var_os("ZRO_NETLINK_GUARD_OBJECT")
                .map(|path| {
                    super::netlink_guard::NetlinkGuard::load(
                        Path::new(&path),
                        network.namespace_inode,
                    )
                })
                .transpose()?;
            let value: Value = serde_json::from_str(&command_json.to_string_lossy())
                .map_err(|error| format!("invalid ZRO_WORKER_COMMAND: {error}"))?;
            let command = value
                .as_array()
                .ok_or_else(|| "ZRO_WORKER_COMMAND must be a JSON argv array".to_owned())?;
            let argv: Vec<&str> = command
                .iter()
                .map(|item| {
                    item.as_str()
                        .ok_or_else(|| "ZRO_WORKER_COMMAND entries must be strings".to_owned())
                })
                .collect::<Result<_, _>>()?;
            let executable = argv
                .first()
                .copied()
                .ok_or_else(|| "ZRO_WORKER_COMMAND must not be empty".to_owned())?;
            let mut process = Command::new(executable);
            process
                .args(&argv[1..])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for name in ["ZRO_WORKER_CONFIG", "ZRO_HOST_NETNS_INODE"] {
                if let Some(value) = env::var_os(name) {
                    process.env(name, value);
                }
            }
            unsafe {
                process.pre_exec(|| {
                    if libc::syscall(
                        libc::SYS_close_range,
                        3_u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::prctl(
                        libc::PR_CAP_AMBIENT,
                        libc::PR_CAP_AMBIENT_CLEAR_ALL,
                        0,
                        0,
                        0,
                    ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    let header = [0x20080522_u32, 0];
                    let capabilities = [0_u32; 6];
                    if libc::syscall(libc::SYS_capset, header.as_ptr(), capabilities.as_ptr()) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = process
                .spawn()
                .map_err(|error| format!("failed to start supervised worker: {error}"))?;
            let pid = child.id();
            let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if descriptor < 0 {
                let error = io::Error::last_os_error();
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot establish worker pidfd identity: {error}"));
            }
            let pidfd = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
            let start_time = match process_start_time(pid) {
                Ok(value) => value,
                Err(error) => {
                    let mut child = child;
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            };
            let generation = format!("worker-{pid}-{start_time}");
            Ok(Some(Arc::new(Self {
                child: Mutex::new(child),
                pidfd,
                pid,
                start_time,
                generation,
                network,
                netlink_guard,
            })))
        }

        fn ready(&self) -> bool {
            if self
                .netlink_guard
                .as_ref()
                .is_some_and(|guard| guard.evidence().is_err())
            {
                return false;
            }
            if self.network.validate().is_err() || !self.tree_is_isolated() {
                return false;
            }
            let mut descriptor = libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut descriptor, 1, 0) } != 0 {
                return false;
            }
            self.child
                .lock()
                .map(|mut child| {
                    child
                        .try_wait()
                        .map(|status| status.is_none())
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        }

        fn tree_is_isolated(&self) -> bool {
            let Ok(tasks) = owned_worker_tasks(self.pid) else {
                return false;
            };
            for pid in tasks {
                let metadata = match fs::metadata(format!("/proc/{pid}/ns/net")) {
                    Ok(metadata) => metadata,
                    Err(error) if pid != self.pid && error.kind() == io::ErrorKind::NotFound => {
                        continue
                    }
                    Err(_) => return false,
                };
                if metadata.ino() != self.network.namespace_inode {
                    return false;
                }
                let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
                    Ok(status) => status,
                    Err(error) if pid != self.pid && error.kind() == io::ErrorKind::NotFound => {
                        continue
                    }
                    Err(_) => return false,
                };
                for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
                    if !status.lines().any(|line| {
                        line.strip_prefix(field)
                            .is_some_and(|value| u64::from_str_radix(value.trim(), 16) == Ok(0))
                    }) {
                        return false;
                    }
                }
                if !status.lines().any(|line| {
                    line.strip_prefix("NoNewPrivs:")
                        .is_some_and(|value| value.trim() == "1")
                }) {
                    return false;
                }
            }
            true
        }
    }

    impl Drop for WorkerSupervisor {
        fn drop(&mut self) {
            if let Ok(mut child) = self.child.lock() {
                if child.try_wait().ok().flatten().is_none() {
                    unsafe {
                        libc::kill(-(self.pid as i32), libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }

    fn owned_worker_tasks(root_pid: u32) -> Result<BTreeSet<u32>, String> {
        let mut pids = BTreeSet::new();
        let mut processes = vec![root_pid];
        let mut visited = BTreeSet::new();
        while let Some(pid) = processes.pop() {
            if !visited.insert(pid) {
                continue;
            }
            let tasks = match fs::read_dir(format!("/proc/{pid}/task")) {
                Ok(tasks) => tasks,
                Err(error) if pid != root_pid && error.kind() == io::ErrorKind::NotFound => {
                    continue
                }
                Err(error) => return Err(error.to_string()),
            };
            for task in tasks {
                let task = task.map_err(|error| error.to_string())?;
                let tid: u32 = task
                    .file_name()
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "invalid task id")?;
                pids.insert(tid);
                if pids.len() > 1024 {
                    return Err("worker task tree exceeds capacity".to_owned());
                }
                let children = match fs::read_to_string(task.path().join("children")) {
                    Ok(children) => children,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        pids.remove(&tid);
                        continue;
                    }
                    Err(error) => return Err(error.to_string()),
                };
                for child in children.split_whitespace() {
                    processes.push(child.parse().map_err(|_| "invalid child id")?);
                }
            }
        }
        Ok(pids)
    }

    fn process_start_time(pid: u32) -> Result<u64, String> {
        let value = fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|error| format!("failed to read worker identity: {error}"))?;
        let suffix = value
            .rsplit_once(") ")
            .ok_or_else(|| "invalid worker stat format".to_owned())?
            .1;
        suffix
            .split_whitespace()
            .nth(19)
            .ok_or_else(|| "worker start time is missing".to_owned())?
            .parse::<u64>()
            .map_err(|error| format!("invalid worker start time: {error}"))
    }

    fn owns_worker_socket(root_pid: u32, socket_path: &str) -> Result<bool, String> {
        if !Path::new(socket_path).is_absolute() || socket_path.chars().any(char::is_whitespace) {
            return Err("worker socket must be an absolute path without whitespace".into());
        }
        let table = fs::read_to_string("/proc/net/unix").map_err(|error| error.to_string())?;
        let inodes: BTreeSet<String> = table
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 8 && fields[3] == "00010000" && fields[7] == socket_path)
                    .then(|| format!("socket:[{}]", fields[6]))
            })
            .collect();
        if inodes.is_empty() {
            return Ok(false);
        }
        for pid in owned_worker_tasks(root_pid)? {
            let entries = match fs::read_dir(format!("/proc/{pid}/fd")) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.to_string()),
            };
            for entry in entries {
                let path = entry.map_err(|error| error.to_string())?.path();
                match fs::read_link(path) {
                    Ok(target) if inodes.contains(target.to_string_lossy().as_ref()) => {
                        return Ok(true)
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        Ok(false)
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObserverEvent {
        sequence: u64,
        request_generation: u64,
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
        operation_id: u64,
        syscall_id: u64,
        syscall_result: i64,
        origin_generation: u64,
        phase: u32,
        descriptor_kind: u32,
        network_namespace_inode: u64,
        socket_namespace_inode: u64,
    }

    struct ActiveRequest {
        request_id: String,
        request_digest: String,
        started_ns: u64,
        closed_ns: Option<u64>,
        last_heartbeat_ns: u64,
        heartbeat_count: u64,
        next_sequence: u64,
        sequence_gap_count: u64,
        event_count: u64,
        pending_events: BTreeMap<u64, ObserverEvent>,
        pids: BTreeSet<u32>,
        dropped_reasons: BTreeSet<String>,
        overflow_count: u64,
        event_counts: BTreeMap<String, u64>,
        lost_events_at_begin: u64,
        stats_available_at_begin: bool,
        request_generation: u64,
        worker_pid: u32,
        worker_start_time: u64,
        worker_generation: String,
    }

    struct RuntimeState {
        active: Option<ActiveRequest>,
        global_dropped_reasons: BTreeSet<String>,
        collector_version: String,
        kernel_release: String,
        btf_fingerprint: String,
        collector_binary_digest: String,
        live_pids: BTreeSet<u32>,
        baseline_next_sequence: u64,
        baseline_pending: BTreeMap<u64, ObserverEvent>,
        baseline_event_counts: BTreeMap<String, u64>,
        baseline_lost_events: u64,
        syscall_entries: BTreeMap<(u32, u64), ObserverEvent>,
        network_namespace_inode: u64,
        has_netlink_guard: bool,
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
                live_pids: BTreeSet::new(),
                baseline_next_sequence: 0,
                baseline_pending: BTreeMap::new(),
                baseline_event_counts: BTreeMap::new(),
                baseline_lost_events: 0,
                syscall_entries: BTreeMap::new(),
                network_namespace_inode: 0,
                has_netlink_guard: false,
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
            worker_start_time: u64,
            worker_generation: String,
            request_generation: u64,
            lost_events: Option<u64>,
        ) -> Result<(), String> {
            if self.active.is_some() {
                return Err("collector request already active".to_owned());
            }
            if request_id.is_empty() || request_digest.is_empty() || root_pid == 0 {
                return Err("invalid begin request".to_owned());
            }
            if !self.global_dropped_reasons.is_empty() {
                return Err("observer has unresolved baseline or runtime failures".to_owned());
            }
            self.live_pids.insert(root_pid);
            let timestamp = monotonic_ns()?;
            self.active = Some(ActiveRequest {
                request_id,
                request_digest,
                started_ns: timestamp,
                closed_ns: None,
                last_heartbeat_ns: timestamp,
                heartbeat_count: 0,
                next_sequence: 0,
                sequence_gap_count: 0,
                event_count: 0,
                pending_events: BTreeMap::new(),
                pids: BTreeSet::from([root_pid]),
                dropped_reasons: self.global_dropped_reasons.clone(),
                overflow_count: 0,
                event_counts: BTreeMap::new(),
                lost_events_at_begin: lost_events.unwrap_or_default(),
                stats_available_at_begin: lost_events.is_some(),
                request_generation,
                worker_pid: root_pid,
                worker_start_time,
                worker_generation,
            });
            Ok(())
        }

        fn heartbeat(&mut self, request_id: &str) -> Result<(), String> {
            let timestamp = monotonic_ns()?;
            self.record_heartbeat(request_id, timestamp)
        }

        fn record_heartbeat(&mut self, request_id: &str, timestamp: u64) -> Result<(), String> {
            let active = self
                .active
                .as_mut()
                .ok_or_else(|| "collector request is not active".to_owned())?;
            if active.request_id != request_id {
                return Err("request id does not match active collector request".to_owned());
            }
            if timestamp < active.last_heartbeat_ns {
                active.dropped_reasons.insert("clock_regression".to_owned());
            } else if timestamp.saturating_sub(active.last_heartbeat_ns) > HEARTBEAT_TIMEOUT_NS {
                active
                    .dropped_reasons
                    .insert("heartbeat_timeout".to_owned());
            }
            active.last_heartbeat_ns = timestamp;
            active.heartbeat_count += 1;
            Ok(())
        }

        fn record_event(&mut self, event: ObserverEvent) {
            if (event.descriptor_kind == 7 || event.kind == 25) && !self.has_netlink_guard {
                self.mark_failure("netlink_guard_missing");
                return;
            }
            if event.network_namespace_inode != self.network_namespace_inode
                || (matches!(event.descriptor_kind, 3 | 7)
                    && event.socket_namespace_inode != self.network_namespace_inode)
            {
                self.mark_failure("network_namespace_mismatch");
                return;
            }
            if event.reserved > 1 {
                self.mark_failure("malformed_event");
                return;
            }
            if event.request_generation == 0 {
                self.record_baseline(event);
                return;
            }
            let Some(active) = self.active.as_mut() else {
                self.mark_failure("event_outside_request");
                return;
            };
            if event.request_generation != active.request_generation
                || event.monotonic_ns < active.started_ns
            {
                active
                    .dropped_reasons
                    .insert("request_generation_mismatch".to_owned());
                return;
            }
            if event.sequence < active.next_sequence
                || active.pending_events.contains_key(&event.sequence)
            {
                active.dropped_reasons.insert("sequence_replay".to_owned());
                return;
            }
            if active.event_count + active.pending_events.len() as u64 >= EVENT_CAPACITY {
                active.overflow_count += 1;
                active.dropped_reasons.insert("buffer_overflow".to_owned());
                return;
            }
            active.pending_events.insert(event.sequence, event);
            loop {
                let next = self
                    .active
                    .as_mut()
                    .and_then(|active| active.pending_events.remove(&active.next_sequence));
                match next {
                    Some(event) => self.record_ordered_event(event),
                    None => break,
                }
            }
        }

        fn record_baseline(&mut self, event: ObserverEvent) {
            if event.sequence < self.baseline_next_sequence
                || self.baseline_pending.contains_key(&event.sequence)
            {
                self.mark_failure("baseline_sequence_replay");
                return;
            }
            if self.baseline_pending.len() >= EVENT_CAPACITY as usize {
                self.mark_failure("baseline_buffer_overflow");
                return;
            }
            self.baseline_pending.insert(event.sequence, event);
            while let Some(event) = self.baseline_pending.remove(&self.baseline_next_sequence) {
                self.baseline_next_sequence = self.baseline_next_sequence.saturating_add(1);
                if !self.live_pids.contains(&event.pid) {
                    self.mark_failure("baseline_unowned_process");
                    continue;
                }
                if let Err(reason) = self.update_live_tree(&event) {
                    self.mark_failure(reason);
                    continue;
                }
                self.record_syscall_metadata(&event, true);
                let Some(kind) = event_kind(&event) else {
                    self.mark_failure("unknown_event_kind");
                    continue;
                };
                let counter = self
                    .baseline_event_counts
                    .entry(kind.to_owned())
                    .or_default();
                *counter = counter.saturating_add(1);
                if is_retention_risk(&event) {
                    self.mark_failure(if event.reserved == 1 {
                        "boundary_activity"
                    } else {
                        "background_activity"
                    });
                }
            }
        }

        fn update_live_tree(&mut self, event: &ObserverEvent) -> Result<(), &'static str> {
            if event.kind == 1 {
                if event.parent_pid != event.pid
                    || event.value == 0
                    || event.value > u32::MAX as u64
                {
                    return Err("fork_parent_mismatch");
                }
                if self.live_pids.len() >= 1024 {
                    return Err("owned_pid_capacity");
                }
                self.live_pids.insert(event.value as u32);
            } else if event.kind == 3 {
                self.live_pids.remove(&event.pid);
            }
            Ok(())
        }

        fn record_syscall_metadata(&mut self, event: &ObserverEvent, baseline: bool) {
            if event.phase == 0 {
                if !matches!(event.kind, 1..=3) || event.operation_id != 0 {
                    self.mark_failure("malformed_syscall_phase");
                }
                return;
            }
            if event.operation_id == 0 || !matches!(event.phase, 1 | 2) || event.descriptor_kind > 7
            {
                self.mark_failure("malformed_syscall_phase");
                return;
            }
            let key = (event.pid, event.operation_id);
            if event.phase == 1 {
                if event.origin_generation != event.request_generation
                    || self.syscall_entries.contains_key(&key)
                {
                    self.mark_failure("syscall_entry_mismatch");
                    return;
                }
                if self.syscall_entries.len() >= 4096 {
                    self.mark_failure("pending_syscall_capacity");
                    return;
                }
                self.syscall_entries.insert(key, *event);
                if event.kind == 90 {
                    self.mark_failure("unsupported_mutation_syscall");
                }
                if matches!(event.kind, 11 | 12 | 24) && matches!(event.descriptor_kind, 0 | 5 | 6)
                {
                    self.mark_failure("unclassified_write_descriptor");
                }
                return;
            }
            let Some(entry) = self.syscall_entries.remove(&key) else {
                self.mark_failure("orphan_syscall_return");
                return;
            };
            if entry.syscall_id != event.syscall_id
                || entry.kind != event.kind
                || entry.origin_generation != event.origin_generation
                || entry.value != event.value
                || entry.descriptor_kind != event.descriptor_kind
            {
                self.mark_failure("syscall_return_mismatch");
                return;
            }
            if event.origin_generation != event.request_generation && is_retention_risk(&entry) {
                self.mark_failure("cross_boundary_syscall");
            }
            let counts = if baseline {
                &mut self.baseline_event_counts
            } else if let Some(active) = self.active.as_mut() {
                &mut active.event_counts
            } else {
                return;
            };
            *counts.entry("completed_syscalls".into()).or_default() += 1;
            if event.syscall_result < 0 {
                *counts.entry("syscall_failures".into()).or_default() += 1;
                return;
            }
            let bytes = event.syscall_result as u64;
            if matches!(event.kind, 11 | 12) {
                let name = match event.descriptor_kind {
                    1 => "successful_write_bytes",
                    2 => "successful_ipc_write_bytes",
                    3 => "successful_network_send_bytes",
                    4 => "discarded_write_bytes",
                    7 => "successful_netlink_query_bytes",
                    _ => return,
                };
                *counts.entry(name.into()).or_default() += bytes;
            } else if event.kind == 24 {
                let name = if event.descriptor_kind == 7 {
                    "successful_netlink_query_bytes"
                } else if event.descriptor_kind == 2 {
                    "successful_ipc_write_bytes"
                } else {
                    "successful_network_send_bytes"
                };
                *counts.entry(name.into()).or_default() += bytes;
            }
        }

        fn check_baseline(&mut self, watermark: u64, lost_events: u64) {
            if self.baseline_next_sequence < watermark {
                self.mark_failure("baseline_sequence_gap");
            }
            if lost_events > self.baseline_lost_events {
                self.mark_failure("kernel_event_loss");
            }
            self.baseline_lost_events = lost_events;
        }

        fn record_ordered_event(&mut self, event: ObserverEvent) {
            self.record_syscall_metadata(&event, false);
            if let Err(reason) = self.update_live_tree(&event) {
                self.mark_failure(reason);
            }
            let Some(active) = self.active.as_mut() else {
                return;
            };
            if event.monotonic_ns < active.started_ns {
                active
                    .dropped_reasons
                    .insert("event_before_request".to_owned());
                return;
            }
            if event.request_generation != active.request_generation {
                active
                    .dropped_reasons
                    .insert("request_generation_mismatch".to_owned());
                return;
            }
            let sequence_matches = event.sequence == active.next_sequence;
            if !sequence_matches {
                if event.sequence > active.next_sequence {
                    active.sequence_gap_count = active
                        .sequence_gap_count
                        .saturating_add(event.sequence - active.next_sequence);
                    active.dropped_reasons.insert("sequence_gap".to_owned());
                } else {
                    active.dropped_reasons.insert("sequence_replay".to_owned());
                }
                active.next_sequence = event.sequence.saturating_add(1);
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
            let Some(kind) = event_kind(&event) else {
                active
                    .dropped_reasons
                    .insert("unknown_event_kind".to_owned());
                return;
            };
            active.event_count += 1;
            if sequence_matches {
                active.next_sequence = active.next_sequence.saturating_add(1);
            }
            *active.event_counts.entry(kind.to_owned()).or_default() += 1;
            if event.phase == 1
                && (event.kind == 20
                    || (matches!(event.kind, 11 | 12 | 24) && event.descriptor_kind == 3))
                && is_external_network(&event)
            {
                *active
                    .event_counts
                    .entry("external_connect".to_owned())
                    .or_default() += 1;
            }
        }

        fn finalize(
            &mut self,
            request_id: String,
            response_digest: String,
            lost_events: Option<u64>,
            generated_events: Option<u64>,
        ) -> Result<Value, String> {
            let now = monotonic_ns()?;
            let mut active = self
                .active
                .take()
                .ok_or_else(|| "collector request is not active".to_owned())?;
            if active.request_id != request_id {
                self.active = Some(active);
                return Err("request id does not match active collector request".to_owned());
            }
            let timestamp = active.closed_ns.unwrap_or(now);
            if timestamp <= active.started_ns {
                active.dropped_reasons.insert("clock_regression".to_owned());
            }
            if now.saturating_sub(active.last_heartbeat_ns) > HEARTBEAT_TIMEOUT_NS {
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
                        active.sequence_gap_count = active
                            .sequence_gap_count
                            .saturating_add(lost_events - active.lost_events_at_begin);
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
            if let Some(generated) = generated_events {
                if generated != active.next_sequence {
                    active.sequence_gap_count = generated
                        .saturating_sub(active.event_count + active.pending_events.len() as u64);
                    active.dropped_reasons.insert("sequence_gap".to_owned());
                }
            } else {
                active
                    .dropped_reasons
                    .insert("sequence_counter_unavailable".to_owned());
            }
            Ok(json!({
                "observer_version": "observer-envelope-v2",
                "request_id": active.request_id,
                "tracee_pid_set": active.pids.into_iter().collect::<Vec<_>>(),
                "monotonic_start": active.started_ns as f64 / 1_000_000_000.0,
                "monotonic_end": timestamp as f64 / 1_000_000_000.0,
                "sequence_start": 0,
                "sequence_end": generated_events.unwrap_or(active.next_sequence),
                "sequence_gap_count": active.sequence_gap_count,
                "dropped_events": active.overflow_count.max(active.sequence_gap_count),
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
                "worker_pid": active.worker_pid,
                "worker_start_time": active.worker_start_time,
                "worker_generation": active.worker_generation,
                "baseline_sequence_end": self.baseline_next_sequence,
                "syscall_abi_version": "linux-syscall-v3",
                "baseline_event_counts": self.baseline_event_counts,
            }))
        }
    }

    pub struct EbpfRuntime {
        state: Arc<Mutex<RuntimeState>>,
        stats_map: MapHandle,
        request_control_map: MapHandle,
        event_sequence_map: MapHandle,
        owned_pids_map: MapHandle,
        inflight_map: MapHandle,
        pending_syscalls_map: MapHandle,
        drain_requested: Arc<AtomicU64>,
        drain_completed: Arc<AtomicU64>,
        worker: Option<Arc<WorkerSupervisor>>,
        stop: Arc<AtomicBool>,
        poll_thread: Option<JoinHandle<()>>,
    }

    impl EbpfRuntime {
        pub fn load(
            object_path: &Path,
            worker: Option<Arc<WorkerSupervisor>>,
        ) -> Result<Self, String> {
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
            let request_control_map_ref = object
                .maps()
                .find(|map| map.name() == "request_control")
                .ok_or_else(|| "BPF object is missing request_control map".to_owned())?;
            let request_control_map = MapHandle::try_from(&request_control_map_ref)
                .map_err(|error| format!("failed to duplicate request control map: {error}"))?;
            let event_sequence_map_ref =
                object
                    .maps()
                    .find(|map| map.name() == "event_sequence")
                    .ok_or_else(|| "BPF object is missing event_sequence map".to_owned())?;
            let event_sequence_map = MapHandle::try_from(&event_sequence_map_ref)
                .map_err(|error| format!("failed to duplicate event sequence map: {error}"))?;
            let owned_pids_map_ref = object
                .maps()
                .find(|map| map.name() == "owned_pids")
                .ok_or_else(|| "BPF object is missing owned_pids map".to_owned())?;
            let owned_pids_map = MapHandle::try_from(&owned_pids_map_ref)
                .map_err(|error| format!("failed to duplicate owned PID map: {error}"))?;
            let state = Arc::new(Mutex::new(RuntimeState::new(
                env!("CARGO_PKG_VERSION").to_owned(),
                kernel_release,
                btf_fingerprint,
                collector_binary_digest,
            )));
            if let Some(worker) = &worker {
                state
                    .lock()
                    .map_err(|_| "collector state poisoned")?
                    .network_namespace_inode = worker.network.namespace_inode;
                state
                    .lock()
                    .map_err(|_| "collector state poisoned")?
                    .has_netlink_guard = worker.netlink_guard.is_some();
            }
            let inflight_map_ref = object
                .maps()
                .find(|map| map.name() == "inflight")
                .ok_or("BPF object is missing inflight map")?;
            let inflight_map =
                MapHandle::try_from(&inflight_map_ref).map_err(|error| error.to_string())?;
            let pending_map_ref = object
                .maps()
                .find(|map| map.name() == "pending_syscalls")
                .ok_or("BPF object is missing pending syscalls map")?;
            let pending_syscalls_map =
                MapHandle::try_from(&pending_map_ref).map_err(|error| error.to_string())?;
            request_control_map
                .update(&[0_u8; 4], &[0_u8; 16], MapFlags::ANY)
                .map_err(|error| error.to_string())?;
            if let Some(worker) = &worker {
                let pids = owned_worker_tasks(worker.pid)?;
                state
                    .lock()
                    .map_err(|_| "collector state poisoned")?
                    .live_pids = pids.clone();
                for pid in pids {
                    owned_pids_map
                        .update(&pid.to_ne_bytes(), &1_u64.to_ne_bytes(), MapFlags::ANY)
                        .map_err(|error| error.to_string())?;
                }
            }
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
            let drain_requested = Arc::new(AtomicU64::new(0));
            let drain_completed = Arc::new(AtomicU64::new(0));
            let poll_requested = Arc::clone(&drain_requested);
            let poll_completed = Arc::clone(&drain_completed);
            let poll_thread = thread::Builder::new()
                .name("zro-ebpf-ringbuf".to_owned())
                .spawn(move || {
                    let _links = links;
                    while !poll_stop.load(Ordering::Relaxed) {
                        if let Err(error) = ring_buffer.poll(Duration::from_millis(10)) {
                            if let Ok(mut state) = poll_state.lock() {
                                state.mark_failure("ring_buffer_poll_error");
                            }
                            eprintln!("zro collector ring buffer stopped: {error}");
                            break;
                        }
                        let ticket = poll_requested.load(Ordering::Acquire);
                        if ticket > poll_completed.load(Ordering::Relaxed) {
                            if let Err(error) = ring_buffer.consume() {
                                if let Ok(mut state) = poll_state.lock() {
                                    state.mark_failure("ring_buffer_drain_error");
                                }
                                eprintln!("zro collector drain stopped: {error}");
                                break;
                            }
                            poll_completed.store(ticket, Ordering::Release);
                        }
                    }
                })
                .map_err(|error| format!("failed to start ring buffer thread: {error}"))?;
            Ok(Self {
                state,
                stats_map,
                request_control_map,
                event_sequence_map,
                owned_pids_map,
                inflight_map,
                pending_syscalls_map,
                drain_requested,
                drain_completed,
                worker,
                stop,
                poll_thread: Some(poll_thread),
            })
        }

        pub fn worker_status(&self) -> (bool, Option<u32>, Option<u64>, Option<String>) {
            let Some(worker) = &self.worker else {
                return (false, None, None, None);
            };
            if !worker.ready() {
                return (
                    false,
                    Some(worker.pid),
                    Some(worker.start_time),
                    Some(worker.generation.clone()),
                );
            }
            (
                true,
                Some(worker.pid),
                Some(worker.start_time),
                Some(worker.generation.clone()),
            )
        }

        fn set_request_maps(
            &self,
            root_pid: u32,
            generation: u64,
            pids: &BTreeSet<u32>,
        ) -> Result<(), String> {
            for pid in pids {
                if self
                    .owned_pids_map
                    .lookup(&pid.to_ne_bytes(), MapFlags::ANY)
                    .map_err(|error| error.to_string())?
                    .is_none()
                {
                    return Err("worker task is missing from kernel owned tree".into());
                }
            }
            self.event_sequence_map
                .update(&[0_u8; 4], &0_u64.to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| error.to_string())?;
            self.set_gate(1, root_pid, generation)
        }

        fn set_gate(&self, mode: u32, root_pid: u32, generation: u64) -> Result<(), String> {
            let mut control = [0_u8; 16];
            control[0..4].copy_from_slice(&mode.to_ne_bytes());
            control[4..8].copy_from_slice(&root_pid.to_ne_bytes());
            control[8..16].copy_from_slice(&generation.to_ne_bytes());
            self.request_control_map
                .update(&[0_u8; 4], &control, MapFlags::ANY)
                .map_err(|error| format!("failed to replace request gate: {error}"))
        }

        fn close_and_drain(&self) -> Result<(), String> {
            self.set_gate(2, 0, 0)?;
            let deadline = Instant::now() + BOUNDARY_TIMEOUT;
            wait_for_boundary(deadline, "kernel_barrier_timeout", || {
                let raw = self
                    .inflight_map
                    .lookup(&[0_u8; 4], MapFlags::ANY)
                    .map_err(|error| error.to_string())?
                    .ok_or("missing inflight counter")?;
                let count =
                    u64::from_ne_bytes(raw.try_into().map_err(|_| "invalid inflight counter")?);
                Ok(count == 0)
            })?;
            let baseline_watermark = self.baseline_counter()?;
            let ticket = self.drain_requested.fetch_add(1, Ordering::AcqRel) + 1;
            wait_for_boundary(deadline, "ring_buffer_drain_timeout", || {
                Ok(self.drain_completed.load(Ordering::Acquire) >= ticket)
            })?;
            let lost_events = self.stats_counter()?;
            self.state
                .lock()
                .map_err(|_| "collector state poisoned")?
                .check_baseline(baseline_watermark, lost_events);
            Ok(())
        }

        fn fail_boundary(&self, reason: &str) {
            if let Ok(mut state) = self.state.lock() {
                state.mark_failure(reason);
            }
        }

        fn pending_mutations(&self, generation: u64) -> Result<u64, String> {
            let mut count = 0_u64;
            for key in self.pending_syscalls_map.keys() {
                let Some(raw) = self
                    .pending_syscalls_map
                    .lookup(&key, MapFlags::ANY)
                    .map_err(|error| error.to_string())?
                else {
                    continue;
                };
                if raw.len() != std::mem::size_of::<ObserverEvent>() {
                    return Err("pending syscall ABI mismatch".into());
                }
                let event =
                    unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const ObserverEvent) };
                if event.origin_generation == generation && is_retention_risk(&event) {
                    count += 1;
                }
            }
            Ok(count)
        }

        fn baseline_counter(&self) -> Result<u64, String> {
            let raw = self
                .event_sequence_map
                .lookup(&1_u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| error.to_string())?
                .ok_or("missing baseline counter")?;
            Ok(u64::from_ne_bytes(
                raw.try_into().map_err(|_| "invalid baseline counter")?,
            ))
        }

        fn sequence_counter(&self) -> Result<u64, String> {
            let raw = self
                .event_sequence_map
                .lookup(&[0_u8; 4], MapFlags::ANY)
                .map_err(|error| error.to_string())?
                .ok_or("sequence counter missing")?;
            Ok(u64::from_ne_bytes(
                raw.try_into()
                    .map_err(|_| "invalid sequence counter size")?,
            ))
        }

        pub fn observer_ready(&self) -> bool {
            !self.stop.load(Ordering::Acquire)
                && self.worker.as_ref().is_some_and(|worker| worker.ready())
                && self
                    .state
                    .lock()
                    .map(|state| state.global_dropped_reasons.is_empty())
                    .unwrap_or(false)
        }

        pub fn identity(&self) -> Value {
            match self.state.lock() {
                Ok(state) => {
                    json!({"collector_binary_digest": state.collector_binary_digest, "btf_fingerprint": state.btf_fingerprint, "kernel_release": state.kernel_release, "coverage_scope": ["linux-request-v1"], "baseline_sequence_end": state.baseline_next_sequence, "baseline_event_counts": state.baseline_event_counts, "observer_errors": state.global_dropped_reasons, "network_isolation":self.worker.as_ref().map(|worker| worker.network.evidence())})
                }
                Err(_) => json!({}),
            }
        }

        fn clear_request_maps(&self) -> Result<(), String> {
            self.set_gate(0, 0, 0)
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

        pub fn handle(&self, message: &Value, peer_uid: Option<u32>) -> Value {
            let expected_uid = env::var("ZRO_GATEWAY_UID")
                .ok()
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or_else(|| unsafe { libc::geteuid() });
            if peer_uid != Some(expected_uid) {
                return super::response_error(
                    "OBSERVER_REJECTED",
                    "Unix peer UID is not authorized",
                );
            }
            let operation = message
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if self.worker.as_ref().is_some_and(|worker| !worker.ready()) {
                self.fail_boundary("worker_isolation_or_identity_lost");
                return super::response_error(
                    "OBSERVER_UNAVAILABLE",
                    "worker identity or network isolation is unavailable",
                );
            }
            match operation {
                "begin" => {
                    if message.get("root_pid").is_some() {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "root_pid is collector-owned and must not be supplied",
                        );
                    }
                    if message.get("scope").and_then(Value::as_str) != Some("linux-request-v1") {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "unsupported coverage scope",
                        );
                    }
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
                    let (worker_ready, root_pid, worker_start_time, worker_generation) =
                        self.worker_status();
                    if !worker_ready {
                        return super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "supervised worker is not ready",
                        );
                    }
                    let (Some(root_pid), Some(worker_start_time), Some(worker_generation)) =
                        (root_pid, worker_start_time, worker_generation)
                    else {
                        return super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "worker identity is unavailable",
                        );
                    };
                    if let Some(endpoint) = message.get("worker_socket") {
                        let owned = endpoint
                            .as_str()
                            .ok_or_else(|| "invalid worker socket".to_owned())
                            .and_then(|socket_path| owns_worker_socket(root_pid, socket_path));
                        if !matches!(owned, Ok(true)) {
                            return super::response_error(
                                "OBSERVER_REJECTED",
                                "worker endpoint is not owned by the supervised worker tree",
                            );
                        }
                    }
                    if self
                        .state
                        .lock()
                        .map(|state| state.active.is_some())
                        .unwrap_or(true)
                    {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "collector request already active",
                        );
                    }
                    if let Err(error) = self.close_and_drain() {
                        self.fail_boundary("boundary_unavailable");
                        return super::response_error("OBSERVER_UNAVAILABLE", error);
                    }
                    if !matches!(self.pending_mutations(0), Ok(0)) {
                        self.fail_boundary("pending_baseline_mutation");
                        return super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "idle mutation has not completed",
                        );
                    }
                    let lost_events = self.stats_counter().ok();
                    let request_generation = match monotonic_ns() {
                        Ok(value) if value > 0 => value,
                        _ => {
                            return super::response_error(
                                "OBSERVER_UNAVAILABLE",
                                "clock unavailable",
                            )
                        }
                    };
                    let pids = match owned_worker_tasks(root_pid) {
                        Ok(pids) => pids,
                        Err(error) => return super::response_error("OBSERVER_UNAVAILABLE", error),
                    };
                    match self.state.lock() {
                        Ok(mut state) => {
                            if let Err(error) = state.begin(
                                request_id,
                                request_digest,
                                root_pid,
                                worker_start_time,
                                worker_generation.clone(),
                                request_generation,
                                lost_events,
                            ) {
                                return super::response_error("OBSERVER_REJECTED", error);
                            }
                            if let Some(active) = state.active.as_mut() {
                                active.pids = pids.clone();
                            }
                            if let Err(error) =
                                self.set_request_maps(root_pid, request_generation, &pids)
                            {
                                state.active = None;
                                let _ = self.clear_request_maps();
                                return super::response_error("OBSERVER_UNAVAILABLE", error);
                            }
                            let started_ns = match monotonic_ns() {
                                Ok(timestamp) => timestamp,
                                Err(error) => {
                                    state.mark_failure("clock_unavailable");
                                    return super::response_error("OBSERVER_UNAVAILABLE", error);
                                }
                            };
                            if let Some(active) = state.active.as_mut() {
                                active.started_ns = started_ns;
                                active.last_heartbeat_ns = started_ns;
                            }
                            json!({"ok": true, "worker_pid": root_pid, "worker_start_time": worker_start_time, "worker_generation": worker_generation, "sequence_baseline": 0})
                        }
                        Err(_) => super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "collector state poisoned",
                        ),
                    }
                }
                "heartbeat" => {
                    let request_id = message
                        .get("request_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if request_id.is_empty() {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "heartbeat request id is required",
                        );
                    }
                    match self.state.lock() {
                        Ok(mut state) => match state.heartbeat(request_id) {
                            Ok(()) => json!({"ok": true}),
                            Err(error) => super::response_error("OBSERVER_REJECTED", error),
                        },
                        Err(_) => super::response_error(
                            "OBSERVER_UNAVAILABLE",
                            "collector state is poisoned",
                        ),
                    }
                }
                "end" => {
                    let request_id = message
                        .get("request_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if request_id.is_empty() {
                        return super::response_error(
                            "OBSERVER_REJECTED",
                            "end request id is required",
                        );
                    }
                    match self.state.lock() {
                        Ok(state)
                            if state
                                .active
                                .as_ref()
                                .map(|active| active.request_id.as_str())
                                != Some(request_id.as_str()) =>
                        {
                            return super::response_error(
                                "OBSERVER_REJECTED",
                                "request id does not match active collector request",
                            );
                        }
                        Err(_) => {
                            return super::response_error(
                                "OBSERVER_UNAVAILABLE",
                                "collector state is poisoned",
                            )
                        }
                        _ => {}
                    }
                    let closed_ns = match monotonic_ns() {
                        Ok(timestamp) => timestamp,
                        Err(error) => return super::response_error("OBSERVER_UNAVAILABLE", error),
                    };
                    if let Ok(mut state) = self.state.lock() {
                        if let Some(active) = state.active.as_mut() {
                            active.closed_ns = Some(closed_ns);
                        }
                    }
                    if !self.worker_status().0 {
                        if let Ok(mut state) = self.state.lock() {
                            state.mark_failure("worker_exit");
                        }
                    }
                    if let Err(error) = self.close_and_drain() {
                        self.fail_boundary("boundary_unavailable");
                        return super::response_error("OBSERVER_UNAVAILABLE", error);
                    }
                    let generation = self.state.lock().ok().and_then(|state| {
                        state
                            .active
                            .as_ref()
                            .map(|active| active.request_generation)
                    });
                    let pending = generation
                        .ok_or("missing active generation")
                        .and_then(|value| {
                            self.pending_mutations(value)
                                .map_err(|_| "pending syscall lookup failed")
                        });
                    if pending.is_err() || pending.as_ref().is_ok_and(|count| *count > 0) {
                        self.fail_boundary("pending_mutation_at_boundary");
                    }
                    let lost_events = self.stats_counter().ok();
                    let generated_events = self.sequence_counter().ok();
                    match self.state.lock() {
                        Ok(mut state) => match state.finalize(
                            request_id,
                            message
                                .get("response_digest")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            lost_events,
                            generated_events,
                        ) {
                            Ok(mut coverage) => {
                                if let Some(guard) = self
                                    .worker
                                    .as_ref()
                                    .and_then(|worker| worker.netlink_guard.as_ref())
                                {
                                    match guard.evidence() {
                                        Ok(evidence) => {
                                            coverage["netlink_guard"] = evidence;
                                            coverage["syscall_abi_version"] =
                                                json!("linux-syscall-v4");
                                        }
                                        Err(error) => {
                                            state.mark_failure("netlink_guard_unavailable");
                                            return super::response_error(
                                                "OBSERVER_UNAVAILABLE",
                                                error,
                                            );
                                        }
                                    }
                                }
                                coverage["boundary_barrier_version"] = json!("kernel-inflight-v2");
                                coverage["pending_mutations_at_end"] =
                                    json!(pending.unwrap_or(u64::MAX));
                                coverage["boundary_inflight"] = json!(0);
                                coverage["boundary_drain_complete"] = json!(true);
                                coverage["network_isolation"] = self
                                    .worker
                                    .as_ref()
                                    .map(|worker| worker.network.evidence())
                                    .unwrap_or(Value::Null);
                                if let Err(error) = self.clear_request_maps() {
                                    state.mark_failure("boundary_unavailable");
                                    return super::response_error("OBSERVER_UNAVAILABLE", error);
                                }
                                json!({"ok": true, "coverage": coverage})
                            }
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
            if let Err(error) = self.close_and_drain() {
                self.fail_boundary("boundary_unavailable");
                eprintln!("zro collector abort boundary failed: {error}");
            }
            if let Err(error) = self.clear_request_maps() {
                self.fail_boundary("boundary_unavailable");
                eprintln!("zro collector abort gate failed: {error}");
            }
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

    fn wait_for_boundary(
        deadline: Instant,
        timeout_reason: &str,
        mut is_complete: impl FnMut() -> Result<bool, String>,
    ) -> Result<(), String> {
        loop {
            if Instant::now() >= deadline {
                return Err(timeout_reason.to_owned());
            }
            if is_complete()? {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(1));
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

    fn event_kind(event: &ObserverEvent) -> Option<&'static str> {
        if event.phase == 2 {
            return Some("syscall_return");
        }
        Some(match event.kind {
            1 => "process_fork",
            2 => "process_exec",
            3 => "process_exit",
            10 if event.flags & (0x3 | 0x40 | 0x200) != 0 => "file_open_write_intent",
            10 => "file_open",
            11 | 12 if event.value == 2 => "sensitive_log_marker",
            11 | 12 if event.descriptor_kind == 2 => "ipc_write_attempt",
            11 | 12 if event.descriptor_kind == 3 => "network_send_attempt",
            11 | 12 if event.descriptor_kind == 4 => "discard_write_attempt",
            11 | 12 if event.descriptor_kind == 7 => "netlink_query_attempt",
            11 | 12 => "file_write_attempt",
            13 => "file_rename",
            14 => "file_unlink",
            20 => "network_connect",
            21 if event.descriptor_kind == 7 => "netlink_kernel_bind",
            21 => "network_bind",
            22 => "network_listen",
            23 => "network_accept",
            24 if event.descriptor_kind == 2 => "ipc_send_attempt",
            24 if event.descriptor_kind == 7 => "netlink_query_attempt",
            25 => "netlink_socket_create",
            24 => "network_send_attempt",
            90 => "unsupported_mutation_syscall",
            _ => return None,
        })
    }

    fn is_retention_risk(event: &ObserverEvent) -> bool {
        matches!(event.kind, 13 | 14 | 90)
            || (matches!(event.kind, 11 | 12)
                && (event.value == 2
                    || (event.descriptor_kind == 3 && is_external_network(event))
                    || !matches!(event.descriptor_kind, 2 | 3 | 4 | 7)))
            || (event.kind == 24
                && !matches!(event.descriptor_kind, 2 | 7)
                && is_external_network(event))
            || (event.kind == 10 && event.flags & (0x3 | 0x40 | 0x200) != 0)
            || (event.kind == 20 && is_external_network(event))
    }

    fn is_external_network(event: &ObserverEvent) -> bool {
        if event.address_family == 16 && event.descriptor_kind == 7 {
            return false;
        }
        match event.address_family {
            1 => event.descriptor_kind != 2,
            2 => {
                let address = event.remote_ipv4.to_ne_bytes();
                address[0] != 127
            }
            10 => {
                let address = event.remote_ipv6;
                let loopback = address[..15].iter().all(|byte| *byte == 0) && address[15] == 1;
                let mapped_loopback = address[..10].iter().all(|byte| *byte == 0)
                    && address[10..12] == [255, 255]
                    && address[12] == 127;
                !(loopback || mapped_loopback)
            }
            _ => true,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn state() -> RuntimeState {
            let mut state = RuntimeState::new(
                "test".into(),
                "kernel".into(),
                "btf".into(),
                "digest".into(),
            );
            state
                .begin(
                    "request".into(),
                    "request-digest".into(),
                    17,
                    1,
                    "worker".into(),
                    123,
                    Some(0),
                )
                .unwrap();
            state.heartbeat("request").unwrap();
            state
        }

        fn event(state: &RuntimeState, sequence: u64) -> ObserverEvent {
            ObserverEvent {
                sequence,
                request_generation: 123,
                monotonic_ns: state.active.as_ref().unwrap().started_ns + 1,
                value: 0,
                auxiliary: 0,
                pid: 17,
                parent_pid: 0,
                kind: 2,
                flags: 0,
                address_family: 0,
                remote_ipv4: 0,
                remote_port: 0,
                reserved: 0,
                remote_ipv6: [0; 16],
                operation_id: 0,
                syscall_id: 0,
                syscall_result: 0,
                origin_generation: 0,
                phase: 0,
                descriptor_kind: 0,
                network_namespace_inode: state.network_namespace_inode,
                socket_namespace_inode: 0,
            }
        }

        fn finish(state: &mut RuntimeState, generated: Option<u64>) -> Value {
            state
                .finalize("request".into(), "response".into(), Some(0), generated)
                .unwrap()
        }

        #[test]
        fn worker_socket_ownership_is_checked_against_proc_file_descriptors() {
            let path = env::temp_dir().join(format!(
                "zro-owned-socket-{}-{}",
                std::process::id(),
                monotonic_ns().unwrap()
            ));
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            assert!(owns_worker_socket(std::process::id(), path.to_str().unwrap()).unwrap());
            assert!(!owns_worker_socket(
                std::process::id(),
                &(path.to_string_lossy().to_string() + ".unowned")
            )
            .unwrap());
            drop(listener);
            fs::remove_file(path).unwrap();
        }

        #[test]
        fn namespace_changes_and_foreign_sockets_invalidate_observation() {
            for foreign_socket in [false, true] {
                let mut state = state();
                state.network_namespace_inode = 42;
                let mut frame = event(&state, 0);
                if foreign_socket {
                    frame.descriptor_kind = 3;
                    frame.socket_namespace_inode = 43;
                } else {
                    frame.network_namespace_inode = 43;
                }
                state.record_event(frame);
                assert!(state
                    .global_dropped_reasons
                    .contains("network_namespace_mismatch"));
            }
        }

        #[test]
        fn private_lan_is_not_loopback_and_cannot_be_allowed_egress() {
            let state = state();
            for address in [
                [10, 0, 0, 1],
                [192, 168, 1, 1],
                [172, 16, 0, 1],
                [169, 254, 1, 1],
                [8, 8, 8, 8],
            ] {
                let mut frame = event(&state, 0);
                frame.address_family = 2;
                frame.remote_ipv4 = u32::from_ne_bytes(address);
                assert!(is_external_network(&frame));
            }
            let mut frame = event(&state, 0);
            frame.address_family = 2;
            frame.remote_ipv4 = u32::from_ne_bytes([127, 0, 0, 1]);
            assert!(!is_external_network(&frame));
            frame.address_family = 10;
            frame.remote_ipv6[15] = 1;
            assert!(!is_external_network(&frame));
            frame.remote_ipv6[0] = 0xfc;
            assert!(is_external_network(&frame));
        }

        #[test]
        fn boundary_waits_for_completion_and_rejects_timeout_or_read_error() {
            let mut remaining = 3_u32;
            wait_for_boundary(Instant::now() + Duration::from_secs(1), "timeout", || {
                remaining -= 1;
                Ok(remaining == 0)
            })
            .unwrap();
            assert_eq!(remaining, 0);
            assert_eq!(
                wait_for_boundary(Instant::now(), "timeout", || Ok(true)),
                Err("timeout".into())
            );
            assert_eq!(
                wait_for_boundary(Instant::now() + Duration::from_secs(1), "timeout", || Err(
                    "map read failed".into()
                )),
                Err("map read failed".into())
            );
        }

        #[test]
        fn idle_baseline_preserves_fork_tree_and_detects_replay() {
            let mut state = state();
            let mut fork = event(&state, 0);
            fork.request_generation = 0;
            fork.kind = 1;
            fork.parent_pid = 17;
            fork.value = 18;
            state.record_event(fork);
            let mut child = fork;
            child.sequence = 1;
            child.kind = 2;
            child.pid = 18;
            state.record_event(child);
            assert!(state.live_pids.contains(&18));
            assert_eq!(state.baseline_next_sequence, 2);
            assert!(state.global_dropped_reasons.is_empty());
            state.record_event(child);
            assert!(state
                .global_dropped_reasons
                .contains("baseline_sequence_replay"));
        }

        #[test]
        fn background_write_and_boundary_write_invalidate_current_and_next_request() {
            for boundary in [false, true] {
                let mut state = state();
                let mut frame = event(&state, 0);
                frame.request_generation = 0;
                frame.kind = 11;
                frame.phase = 1;
                frame.syscall_id = 1;
                frame.operation_id = 1;
                frame.descriptor_kind = 1;
                frame.reserved = u16::from(boundary);
                state.record_event(frame);
                let reason = if boundary {
                    "boundary_activity"
                } else {
                    "background_activity"
                };
                assert!(state
                    .active
                    .as_ref()
                    .unwrap()
                    .dropped_reasons
                    .contains(reason));
                finish(&mut state, Some(0));
                assert!(state
                    .begin(
                        "next".into(),
                        "digest".into(),
                        17,
                        1,
                        "worker".into(),
                        124,
                        Some(0)
                    )
                    .is_err());
            }
        }

        #[test]
        fn baseline_gap_loss_unowned_pid_and_buffer_limit_fail_closed() {
            let mut state = state();
            let mut frame = event(&state, 1);
            frame.request_generation = 0;
            state.record_event(frame);
            state.check_baseline(2, 1);
            assert!(state
                .global_dropped_reasons
                .contains("baseline_sequence_gap"));
            assert!(state.global_dropped_reasons.contains("kernel_event_loss"));
            let mut state = super::tests::state();
            let mut frame = event(&state, 0);
            frame.request_generation = 0;
            frame.pid = 99;
            state.record_event(frame);
            assert!(state
                .global_dropped_reasons
                .contains("baseline_unowned_process"));
            let mut state = super::tests::state();
            let mut frame = event(&state, 1);
            frame.request_generation = 0;
            for sequence in 1..=EVENT_CAPACITY + 1 {
                frame.sequence = sequence;
                state.record_event(frame);
            }
            assert_eq!(state.baseline_pending.len(), EVENT_CAPACITY as usize);
            assert!(state
                .global_dropped_reasons
                .contains("baseline_buffer_overflow"));
        }

        fn syscall_event(
            state: &RuntimeState,
            sequence: u64,
            phase: u32,
            result: i64,
            descriptor_kind: u32,
        ) -> ObserverEvent {
            let mut frame = event(state, sequence);
            frame.kind = 11;
            frame.phase = phase;
            frame.syscall_result = result;
            frame.operation_id = 1;
            frame.syscall_id = 1;
            frame.origin_generation = 123;
            frame.descriptor_kind = descriptor_kind;
            frame.value = 9;
            frame.auxiliary = 10;
            frame
        }

        #[test]
        fn successful_return_counts_actual_partial_write_not_requested_bytes() {
            let mut state = state();
            state.record_event(syscall_event(&state, 0, 1, 0, 1));
            state.record_event(syscall_event(&state, 1, 2, 5, 1));
            let coverage = finish(&mut state, Some(2));
            assert_eq!(coverage["event_counts"]["successful_write_bytes"], 5);
            assert_eq!(coverage["event_counts"]["file_write_attempt"], 1);
            assert_eq!(coverage["event_counts"]["completed_syscalls"], 1);
            assert_eq!(coverage["dropped_reasons"], json!([]));
        }

        #[test]
        fn failed_write_does_not_count_successful_bytes() {
            let mut state = state();
            state.record_event(syscall_event(&state, 0, 1, 0, 1));
            state.record_event(syscall_event(&state, 1, 2, -9, 1));
            let coverage = finish(&mut state, Some(2));
            assert_eq!(coverage["event_counts"]["syscall_failures"], 1);
            assert!(coverage["event_counts"]
                .get("successful_write_bytes")
                .is_none());
        }

        #[test]
        fn unix_ipc_write_is_not_classified_as_disk_retention() {
            let mut state = state();
            state.record_event(syscall_event(&state, 0, 1, 0, 2));
            state.record_event(syscall_event(&state, 1, 2, 8, 2));
            let coverage = finish(&mut state, Some(2));
            assert_eq!(coverage["event_counts"]["successful_ipc_write_bytes"], 8);
            assert!(coverage["event_counts"].get("file_write_attempt").is_none());
        }

        #[test]
        fn mismatched_return_and_cross_boundary_write_fail_closed() {
            let mut state = state();
            state.record_event(syscall_event(&state, 0, 1, 0, 1));
            let mut returned = syscall_event(&state, 1, 2, 5, 1);
            returned.syscall_id = 18;
            state.record_event(returned);
            assert!(state
                .global_dropped_reasons
                .contains("syscall_return_mismatch"));
            let mut state = super::tests::state();
            state.record_event(syscall_event(&state, 0, 1, 0, 1));
            let mut returned = syscall_event(&state, 0, 2, 5, 1);
            returned.request_generation = 0;
            state.record_event(returned);
            assert!(state
                .global_dropped_reasons
                .contains("cross_boundary_syscall"));
        }

        #[test]
        fn event_abi_is_fixed() {
            assert_eq!(std::mem::size_of::<ObserverEvent>(), 144);
        }

        #[test]
        fn unguarded_netlink_is_never_accepted_as_safe_metadata() {
            let mut state = state();
            let frame = syscall_event(&state, 0, 1, 0, 7);
            state.record_event(frame);
            assert!(state
                .global_dropped_reasons
                .contains("netlink_guard_missing"));
        }

        #[test]
        fn guarded_queries_are_not_counted_as_network_egress() {
            let mut state = state();
            state.has_netlink_guard = true;
            let mut entry = syscall_event(&state, 0, 1, 0, 7);
            entry.value = 8;
            entry.kind = 24;
            state.record_event(entry);
            let mut returned = entry;
            returned.sequence = 1;
            returned.phase = 2;
            returned.syscall_result = 20;
            state.record_event(returned);
            let counts = &state.active.as_ref().unwrap().event_counts;
            assert_eq!(counts.get("successful_netlink_query_bytes"), Some(&20));
            assert!(state.global_dropped_reasons.is_empty());
            assert!(state.active.as_ref().unwrap().dropped_reasons.is_empty());
            assert!(!counts.contains_key("successful_network_send_bytes"));
            assert!(!state.global_dropped_reasons.contains("background_activity"));
        }

        #[test]
        fn kernel_sequences_are_reordered_without_false_gaps() {
            let mut state = state();
            for sequence in [2, 0, 1] {
                state.record_event(event(&state, sequence));
            }
            let coverage = finish(&mut state, Some(3));
            assert_eq!(coverage["dropped_reasons"], json!([]));
            assert_eq!(coverage["event_counts"]["process_exec"], 3);
            assert_eq!(coverage["sequence_end"], 3);
        }

        #[test]
        fn replay_is_rejected() {
            let mut state = state();
            state.record_event(event(&state, 0));
            state.record_event(event(&state, 0));
            assert!(finish(&mut state, Some(1))["dropped_reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("sequence_replay")));
        }

        #[test]
        fn missing_last_event_is_detected_by_kernel_watermark() {
            let mut state = state();
            state.record_event(event(&state, 0));
            let coverage = finish(&mut state, Some(2));
            assert_eq!(coverage["sequence_gap_count"], 1);
            assert!(coverage["dropped_reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("sequence_gap")));
        }

        #[test]
        fn generation_and_pid_mismatches_fail_closed() {
            for generation_mismatch in [true, false] {
                let mut state = state();
                let mut frame = event(&state, 0);
                if generation_mismatch {
                    frame.request_generation = 124;
                } else {
                    frame.pid = 18;
                }
                state.record_event(frame);
                let reasons = finish(&mut state, Some(1))["dropped_reasons"]
                    .as_array()
                    .unwrap()
                    .clone();
                let expected = if generation_mismatch {
                    "request_generation_mismatch"
                } else {
                    "unowned_process"
                };
                assert!(reasons.contains(&json!(expected)));
            }
        }

        #[test]
        fn fork_event_adds_child_and_thread_exit_preserves_parent() {
            let mut state = state();
            let mut fork = event(&state, 0);
            fork.kind = 1;
            fork.value = 18;
            fork.parent_pid = 17;
            state.record_event(fork);
            let mut exit = event(&state, 1);
            exit.pid = 18;
            exit.kind = 3;
            state.record_event(exit);
            state.record_event(event(&state, 2));
            let coverage = finish(&mut state, Some(3));
            assert_eq!(coverage["dropped_reasons"], json!([]));
            assert_eq!(coverage["tracee_pid_set"], json!([17, 18]));
        }

        #[test]
        fn reorder_queue_is_bounded_and_overflow_rejected() {
            let mut state = state();
            for sequence in 1..=EVENT_CAPACITY + 1 {
                state.record_event(event(&state, sequence));
            }
            assert_eq!(
                state.active.as_ref().unwrap().pending_events.len(),
                EVENT_CAPACITY as usize
            );
            assert!(
                finish(&mut state, Some(EVENT_CAPACITY + 2))["overflow_count"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
        }

        #[test]
        fn unavailable_counters_and_heartbeat_timeout_fail_closed() {
            let mut state = state();
            state.active.as_mut().unwrap().last_heartbeat_ns = 0;
            let coverage = finish(&mut state, None);
            let reasons = coverage["dropped_reasons"].as_array().unwrap();
            assert!(reasons.contains(&json!("heartbeat_timeout")));
            assert!(reasons.contains(&json!("sequence_counter_unavailable")));
        }

        #[test]
        fn renewed_heartbeat_does_not_erase_previous_timeout() {
            let mut state = state();
            let initial = state.active.as_ref().unwrap().last_heartbeat_ns;
            state
                .record_heartbeat("request", initial + HEARTBEAT_TIMEOUT_NS + 1)
                .unwrap();
            state
                .record_heartbeat("request", initial + HEARTBEAT_TIMEOUT_NS + 2)
                .unwrap();
            assert!(state
                .active
                .as_ref()
                .unwrap()
                .dropped_reasons
                .contains("heartbeat_timeout"));
        }
    }

    pub fn launch_worker() -> Result<Option<Arc<WorkerSupervisor>>, String> {
        WorkerSupervisor::launch()
    }

    pub fn load(worker: Option<Arc<WorkerSupervisor>>) -> Result<EbpfRuntime, String> {
        EbpfRuntime::load(&configured_object_path(), worker)
    }

    pub fn peer_uid(stream: &UnixStream) -> Result<u32, String> {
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
        Ok(credentials.uid)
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
                CollectorRuntime::Ready(runtime) => {
                    let (worker_ready, worker_pid, worker_start_time, worker_generation) =
                        runtime.worker_status();
                    if let Some(identity) = runtime.identity().as_object() {
                        object.extend(identity.clone());
                    }
                    object.insert("loader_ready".to_owned(), Value::Bool(true));
                    object.insert("worker_ready".to_owned(), Value::Bool(worker_ready));
                    let usable = worker_ready && runtime.observer_ready();
                    object.insert("production_usable".to_owned(), Value::Bool(usable));
                    object.insert("available".to_owned(), Value::Bool(usable));
                    if let Some(pid) = worker_pid {
                        object.insert("worker_pid".to_owned(), Value::from(pid));
                    }
                    if let Some(start_time) = worker_start_time {
                        object.insert("worker_start_time".to_owned(), Value::from(start_time));
                    }
                    if let Some(generation) = worker_generation {
                        object.insert("worker_generation".to_owned(), Value::String(generation));
                    }
                    object.insert(
                        "reason".to_owned(),
                        Value::String(
                            if usable {
                                "eBPF programs attached, ring buffer consumer and supervised worker are ready".to_owned()
                            } else {
                                "eBPF programs attached but worker or observer integrity is unavailable".to_owned()
                            },
                        ),
                    );
                }
            }
        }
        json!({"ok": true, "status": status})
    }

    fn handle(&self, message: &Value, peer_uid: Option<u32>) -> Value {
        #[cfg(not(feature = "ebpf"))]
        let _ = peer_uid;
        if message.get("operation").and_then(Value::as_str) == Some("status") {
            return self.status();
        }
        match self {
            CollectorRuntime::Unavailable(reason) => {
                response_error("OBSERVER_UNAVAILABLE", reason.clone())
            }
            #[cfg(feature = "ebpf")]
            CollectorRuntime::Ready(runtime) => runtime.handle(message, peer_uid),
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
    let socket_mode = env::var("ZRO_SOCKET_MODE")
        .ok()
        .and_then(|value| u32::from_str_radix(value.trim_start_matches('0'), 8).ok())
        .unwrap_or(0o660);
    fs::set_permissions(socket_path, fs::Permissions::from_mode(socket_mode))?;
    #[cfg(feature = "ebpf")]
    let runtime = match ebpf::launch_worker().and_then(ebpf::load) {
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
        let peer_uid = ebpf::peer_uid(&stream).ok();
        #[cfg(not(feature = "ebpf"))]
        let peer_uid = None;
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
                Ok(value) => runtime.handle(&value, peer_uid),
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
