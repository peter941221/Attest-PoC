use libbpf_rs::{Link, MapCore, MapFlags, MapHandle, Object, ObjectBuilder};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const GUARD_HOOKS: [&str; 6] = [
    "guard_socket_create",
    "guard_socket_bind",
    "guard_socket_connect",
    "guard_socket_destination",
    "guard_socket_options",
    "guard_netlink_query",
];

pub struct NetlinkGuard {
    _object: Object,
    links: Vec<Link>,
    counters: MapHandle,
    digest: String,
    namespace_inode: u64,
}

pub fn require_active_bpf_lsm(active: &str) -> Result<(), String> {
    if !active.trim().split(',').any(|module| module == "bpf") {
        return Err("BLOCKED_NETLINK_GUARD: bpf LSM is not active; do not widen socket families or change the host kernel automatically".into());
    }
    Ok(())
}

impl NetlinkGuard {
    pub fn load(path: &Path, namespace_inode: u64) -> Result<Self, String> {
        require_active_bpf_lsm(&fs::read_to_string("/sys/kernel/security/lsm").map_err(
            |error| format!("BLOCKED_NETLINK_GUARD: cannot inspect active LSM: {error}"),
        )?)?;
        if namespace_inode == 0 {
            return Err("BLOCKED_NETLINK_GUARD: invalid namespace".into());
        }
        let bytes = fs::read(path).map_err(|error| format!("BLOCKED_NETLINK_GUARD: {error}"))?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        let object = ObjectBuilder::default()
            .open_memory(&bytes)
            .map_err(|error| format!("BLOCKED_NETLINK_GUARD: open: {error}"))?
            .load()
            .map_err(|error| format!("BLOCKED_NETLINK_GUARD: load: {error}"))?;
        let target = object
            .maps()
            .find(|map| map.name() == "protected_namespace")
            .ok_or("BLOCKED_NETLINK_GUARD: missing namespace map")?;
        target
            .update(
                &0_u32.to_ne_bytes(),
                &namespace_inode.to_ne_bytes(),
                MapFlags::ANY,
            )
            .map_err(|error| error.to_string())?;
        let counters = MapHandle::try_from(
            &object
                .maps()
                .find(|map| map.name() == "guard_counts")
                .ok_or("BLOCKED_NETLINK_GUARD: missing counters")?,
        )
        .map_err(|error| error.to_string())?;
        let names: Vec<String> = object
            .progs()
            .map(|program| program.name().to_string_lossy().into_owned())
            .collect();
        if names.len() != GUARD_HOOKS.len()
            || GUARD_HOOKS
                .iter()
                .any(|hook| !names.iter().any(|name| name == hook))
        {
            return Err("BLOCKED_NETLINK_GUARD: unexpected program inventory".into());
        }
        let mut links = Vec::new();
        for program in object.progs_mut() {
            links.push(
                program
                    .attach()
                    .map_err(|error| format!("BLOCKED_NETLINK_GUARD: attach: {error}"))?,
            );
        }
        let guard = Self {
            _object: object,
            links,
            counters,
            digest,
            namespace_inode,
        };
        guard.evidence()?;
        Ok(guard)
    }

    pub fn evidence(&self) -> Result<Value, String> {
        if self.links.len() != GUARD_HOOKS.len() {
            return Err("netlink guard links unavailable".into());
        }
        let mut counts = [0_u64; 2];
        for (index, value) in counts.iter_mut().enumerate() {
            let bytes = self
                .counters
                .lookup(&(index as u32).to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| error.to_string())?
                .ok_or("netlink guard counter missing")?;
            *value = u64::from_ne_bytes(
                bytes
                    .try_into()
                    .map_err(|_| "malformed netlink guard counter")?,
            );
        }
        if counts[0] != 0 {
            return Err("netlink guard denied an unapproved operation".into());
        }
        Ok(
            json!({"version":"netlink-query-v1", "enforcement":"bpf-lsm-copied-message",
            "namespace_inode":self.namespace_inode, "object_digest":self.digest,
            "attached_hooks":GUARD_HOOKS, "allowed_protocol":0, "allowed_message_types":[18,22],
            "message_bytes":20, "denied_operations":counts[0], "allowed_queries":counts[1]}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_support_does_not_replace_active_bpf_lsm() {
        assert!(require_active_bpf_lsm("lockdown,capability,apparmor,ima,evm").is_err());
        assert!(require_active_bpf_lsm("bpf_lsm").is_err());
        assert!(require_active_bpf_lsm("").is_err());
        assert!(require_active_bpf_lsm("capability,bpf,apparmor\n").is_ok());
    }
}
