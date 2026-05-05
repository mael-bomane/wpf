use std::{fs, path::PathBuf};

/// Read `/proc/<pid>/comm`. Returns the trimmed process name on success.
pub fn comm(pid: u32) -> Option<String> {
    let mut p = PathBuf::from("/proc");
    p.push(pid.to_string());
    p.push("comm");
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read full command line from `/proc/<pid>/cmdline` — nul-separated args.
pub fn cmdline(pid: u32) -> Option<String> {
    let mut p = PathBuf::from("/proc");
    p.push(pid.to_string());
    p.push("cmdline");
    let bytes = fs::read(p).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(
        bytes
            .split(|b| *b == 0)
            .filter(|seg| !seg.is_empty())
            .map(|seg| String::from_utf8_lossy(seg).into_owned())
            .collect::<Vec<_>>()
            .join(" "),
    )
}
