use serde::Serialize;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

#[derive(Serialize)]
struct ProbeStatus {
    event_source: &'static str,
    available: bool,
    btf_available: bool,
    tracefs_readable: bool,
    reason: String,
}

fn probe() -> ProbeStatus {
    let btf_available = Path::new("/sys/kernel/btf/vmlinux").is_file();
    let tracefs_readable = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .any(|path| fs::read_dir(path).is_ok());
    ProbeStatus {
        event_source: "ebpf-co-re",
        available: cfg!(feature = "ebpf") && btf_available && tracefs_readable,
        btf_available,
        tracefs_readable,
        reason: if !cfg!(feature = "ebpf") {
            "collector built without ebpf feature".to_owned()
        } else if !btf_available {
            "kernel BTF is unavailable".to_owned()
        } else if !tracefs_readable {
            "tracefs is unavailable or unreadable".to_owned()
        } else {
            "capability prerequisites detected; kernel load still requires runtime privileges"
                .to_owned()
        },
    }
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    let length =
        u32::try_from(payload.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)
}

fn serve(socket_path: &str) -> std::io::Result<()> {
    let _ = fs::remove_file(socket_path);
    if let Some(parent) = Path::new(socket_path).parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    for connection in listener.incoming() {
        let mut stream = connection?;
        loop {
            let mut header = [0_u8; 4];
            if stream.read_exact(&mut header).is_err() {
                break;
            }
            let length = u32::from_be_bytes(header);
            if length == 0 || length > 64 * 1024 {
                write_frame(&mut stream, br#"{"ok":false,"error_code":"INVALID_FRAME","error":"frame exceeds capacity"}"#)?;
                break;
            }
            let mut request = vec![0_u8; length as usize];
            stream.read_exact(&mut request)?;
            let status = probe();
            let response = match serde_json::from_slice::<serde_json::Value>(&request) {
                Err(_) => {
                    serde_json::json!({"ok": false, "error_code": "INVALID_FRAME", "error": "request must be valid JSON"})
                }
                Ok(value) if !value.is_object() => {
                    serde_json::json!({"ok": false, "error_code": "INVALID_FRAME", "error": "request must be an object"})
                }
                Ok(_) if !status.available => {
                    serde_json::json!({"ok": false, "error_code": "OBSERVER_UNAVAILABLE", "error": status.reason.clone(), "probe": status})
                }
                Ok(_) => {
                    serde_json::json!({"ok": false, "error_code": "OBSERVER_NOT_READY", "error": "eBPF loader integration is not enabled in this build", "probe": status})
                }
            };
            write_frame(
                &mut stream,
                serde_json::to_string(&response).unwrap().as_bytes(),
            )?;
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
