//! Running rsync: its overall progress turned into the job's, its
//! summary read into numbers, and its errors kept for the log.

use std::process::Stdio;
use std::time::{Duration, Instant};

use daemon_jobs::{Failure, Progress};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

/// What `--stats` says.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Stats {
    /// Regular files sent (or put in place) this time.
    pub files: u64,
    /// Bytes of those files.
    pub bytes: u64,
    /// Every file, folder and link in the copy.
    pub total_files: u64,
    /// Bytes of every file in it.
    pub total_bytes: u64,
}

/// The number at the start of `text`, written with thousands separators.
fn number(text: &str) -> Option<u64> {
    let digits: String = text
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '.')
        .filter(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

pub fn parse_stats(lines: &[String]) -> Stats {
    let mut stats = Stats::default();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = number(value);
        match key.trim() {
            "Number of files" => stats.total_files = value.unwrap_or_default(),
            "Number of regular files transferred" => stats.files = value.unwrap_or_default(),
            "Total file size" => stats.total_bytes = value.unwrap_or_default(),
            "Total transferred file size" => stats.bytes = value.unwrap_or_default(),
            _ => {}
        }
    }
    stats
}

/// The percentage in a `--info=progress2` line.
pub fn percent(line: &str) -> Option<u8> {
    line.split_whitespace()
        .find_map(|w| w.strip_suffix('%'))
        .and_then(|p| p.parse::<u8>().ok())
        .filter(|p| *p <= 100)
}

enum Event {
    Out(String),
    Err(String),
}

/// How rsync ended: its exit code, numbers and the last of what it said.
pub struct Ran {
    pub code: i32,
    pub stats: Stats,
    pub tail: Vec<String>,
}

impl Ran {
    /// 0, or 24: files that vanished while they were being copied, which
    /// on a running machine is no fault of the copy.
    pub fn ok(&self) -> bool {
        matches!(self.code, 0 | 24)
    }
}

/// Exit codes worth explaining.
pub fn explain(code: i32) -> &'static str {
    match code {
        5 | 12 => "the other side turned the copy down or the connection broke",
        10 | 255 => "SSH couldn't connect, or the other side's host key didn't match",
        11 => "a file couldn't be written",
        23 => "some files couldn't be copied",
        30 | 35 => "the connection stopped answering",
        _ => "rsync failed",
    }
}

/// Runs rsync with `args`, reporting its progress as `phase` between
/// `from` and `to` percent. Fails only if it can't run or is cancelled;
/// how it ended is the caller's to judge.
pub async fn run(
    args: &[String],
    phase: &str,
    (from, to): (u8, u8),
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Ran, Failure> {
    let mut child = Command::new("rsync")
        .args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C.UTF-8")
        .env("HOME", "/var/lib/serveros")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            Failure::new("copy", format!("could not start rsync: {e}"))
                .with_next_step("Install rsync on the machine.")
        })?;

    let (tx, mut rx) = mpsc::channel::<Event>(256);
    if let Some(mut stdout) = child.stdout.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            // Progress lines end in a carriage return, the rest in a newline.
            let mut buf = vec![0u8; 16 * 1024];
            let mut pending = Vec::new();
            while let Ok(n) = stdout.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                for &b in &buf[..n] {
                    if b == b'\r' || b == b'\n' {
                        if !pending.is_empty() {
                            let line = String::from_utf8_lossy(&pending).into_owned();
                            pending.clear();
                            if tx.send(Event::Out(line)).await.is_err() {
                                return;
                            }
                        }
                    } else {
                        pending.push(b);
                    }
                }
            }
            if !pending.is_empty() {
                let _ = tx
                    .send(Event::Out(String::from_utf8_lossy(&pending).into_owned()))
                    .await;
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx.send(Event::Err(line)).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let mut said = Vec::new();
    let mut tail: Vec<String> = Vec::new();
    let mut logged = 0usize;
    let mut last_progress = Instant::now() - Duration::from_secs(60);
    let span = u32::from(to.saturating_sub(from));
    loop {
        tokio::select! {
            event = rx.recv() => match event {
                Some(Event::Out(line)) => {
                    if let Some(p) = percent(&line) {
                        if last_progress.elapsed() >= Duration::from_secs(3) {
                            last_progress = Instant::now();
                            let at = from + (u32::from(p) * span / 100) as u8;
                            progress.phase(phase, Some(at)).await;
                        }
                    } else if !line.trim().is_empty() {
                        said.push(line.trim().to_string());
                    }
                }
                Some(Event::Err(line)) => {
                    if tail.len() == 40 {
                        tail.remove(0);
                    }
                    tail.push(line.clone());
                    // Thousands of vanished files say nothing new.
                    logged += 1;
                    if logged <= 200 {
                        progress.line(line).await;
                    } else if logged == 201 {
                        progress.line("(more of rsync's messages are left out)").await;
                    }
                }
                None => break,
            },
            changed = cancel.changed() => {
                if changed.is_ok() && *cancel.borrow() {
                    if let Some(pid) = child.id() {
                        unsafe { libc::kill(-(pid as i32), libc::SIGTERM) };
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
                    let _ = child.kill().await;
                    return Err(Failure::new("cancelled", "the copy was cancelled"));
                }
                if changed.is_err() {
                    // No one can cancel any more: wait on rsync alone.
                    while let Some(event) = rx.recv().await {
                        match event {
                            Event::Out(line) if percent(&line).is_none() => said.push(line.trim().to_string()),
                            Event::Err(line) => tail.push(line),
                            _ => {}
                        }
                    }
                    break;
                }
            }
        }
    }
    let status = child
        .wait()
        .await
        .map_err(|e| Failure::new("copy", format!("rsync: {e}")))?;
    let stats = parse_stats(&said);
    Ok(Ran {
        code: status.code().unwrap_or(-1),
        stats,
        tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_are_read_from_rsync_s_summary() {
        let lines: Vec<String> = [
            "Number of files: 123,456 (reg: 100,000, dir: 20,000, link: 3,456)",
            "Number of created files: 10 (reg: 10)",
            "Number of deleted files: 0",
            "Number of regular files transferred: 1,234",
            "Total file size: 9,876,543,210 bytes",
            "Total transferred file size: 12,345 bytes",
            "Literal data: 12,345 bytes",
            "sent 13,000 bytes  received 400 bytes  2,680.00 bytes/sec",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            parse_stats(&lines),
            Stats {
                files: 1234,
                bytes: 12345,
                total_files: 123456,
                total_bytes: 9876543210,
            }
        );
    }

    #[test]
    fn progress_lines_give_their_percentage() {
        assert_eq!(
            percent("    1,234,567,890  45%   12.34MB/s    0:01:23 (xfr#12, to-chk=5/100)"),
            Some(45)
        );
        assert_eq!(percent("sending incremental file list"), None);
        assert_eq!(percent("100%"), Some(100));
    }
}
