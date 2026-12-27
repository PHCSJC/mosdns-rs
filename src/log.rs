//! 分级日志：支持按大小轮转（默认 64MB × 5 份），时间戳带毫秒。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const LV_DEBUG: u8 = 0;
pub const LV_INFO: u8 = 1;
pub const LV_WARN: u8 = 2;
pub const LV_ERROR: u8 = 3;

struct FileState {
    f: File,
    path: PathBuf,
    size: u64,
}

struct Logger {
    level: u8,
    file: Option<Mutex<FileState>>,
    stderr: bool,
    max_size: u64,
    keep: usize,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

pub fn parse_level(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "debug" => LV_DEBUG,
        "warn" | "warning" => LV_WARN,
        "error" => LV_ERROR,
        _ => LV_INFO,
    }
}

/// 初始化日志。`path` 为空表示只写 stderr。
/// `max_mb` / `keep` 来自配置文件（`log.max_size_mb` / `log.keep`），
/// 未配置时回退环境变量，再回退内置默认（64MB × 5）。
pub fn init(
    level: &str,
    path: Option<&str>,
    stderr: bool,
    max_mb: Option<u64>,
    keep: Option<usize>,
) -> Result<(), String> {
    let lv = parse_level(level);
    let max_mb = max_mb
        .filter(|v| *v > 0)
        .or_else(|| {
            std::env::var("MOSDNS_RS_LOG_MAX_MB")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
        })
        .unwrap_or(64);
    let keep = keep
        .filter(|v| *v > 0)
        .or_else(|| {
            std::env::var("MOSDNS_RS_LOG_KEEP")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|v| *v > 0)
        })
        .unwrap_or(5);

    // 日志文件打不开就当成启动失败：宁可起不来，也不要"静默不记日志"
    let file = match path {
        Some(p) => match open_append(p) {
            Ok((f, size)) => Some(Mutex::new(FileState {
                f,
                path: PathBuf::from(p),
                size,
            })),
            Err(e) => return Err(format!("cannot open log file {}: {}", p, e)),
        },
        None => None,
    };

    let _ = LOGGER.set(Logger {
        level: lv,
        file,
        stderr,
        max_size: max_mb * 1024 * 1024,
        keep,
    });
    Ok(())
}

fn open_append(p: &str) -> std::io::Result<(File, u64)> {
    let f = OpenOptions::new().create(true).append(true).open(p)?;
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((f, size))
}

/// 该级别是否会被输出（调用方可用它跳过昂贵的字符串拼接）。
pub fn enabled(lv: u8) -> bool {
    match LOGGER.get() {
        Some(l) => lv >= l.level,
        None => true,
    }
}

/// 把来自网络、可能含任意字节的字段（qname 等）转义成单行 ASCII 安全文本。
///
/// - 普通可见 ASCII（0x21..=0x7e，反斜线除外）原样返回且零分配（Cow::Borrowed）；
/// - 反斜线写成 `\\`；
/// - 空格/控制字符/非 ASCII 字节写成 RFC 1035 风格的 `\DDD`（三位十进制）。
///   例如裸空格 → `\032`，0x06 → `\006`，U+FFFD 的 UTF-8 三字节 → `\239\191\189`。
/// 这样 qname 不可能在日志里注入空格、换行或终端控制序列，也不会破坏 key=value 分列。
pub fn escape_field(s: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if s.bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for &b in s.as_bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x21..=0x7e => out.push(b as char),
            _ => {
                out.push('\\');
                out.push((b'0' + b / 100) as char);
                out.push((b'0' + (b / 10) % 10) as char);
                out.push((b'0' + b % 10) as char);
            }
        }
    }
    Cow::Owned(out)
}

fn tz_offset_secs() -> i64 {
    static TZ: OnceLock<i64> = OnceLock::new();
    *TZ.get_or_init(|| {
        std::env::var("MOSDNS_RS_TZ_OFFSET_HOURS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|h| (-12..=14).contains(h))
            .map(|h| h * 3600)
            .unwrap_or(8 * 3600)
    })
}

pub fn now_ms_str() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    // 默认 UTC+8，可通过 MOSDNS_RS_TZ_OFFSET_HOURS 覆盖
    let t = secs + tz_offset_secs();
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, m, dd) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        y,
        m,
        dd,
        h,
        mi,
        s,
        d.subsec_millis()
    )
}

/// Howard Hinnant's days -> (y, m, d)
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn rotate(st: &mut FileState, keep: usize) {
    let base = st.path.clone();
    for i in (1..keep).rev() {
        let from = with_suffix(&base, i);
        let to = with_suffix(&base, i + 1);
        if from.exists() {
            let _ = std::fs::rename(&from, &to);
        }
    }
    let _ = std::fs::rename(&base, with_suffix(&base, 1));
    match open_append(&base.to_string_lossy()) {
        Ok((f, _)) => {
            st.f = f;
            st.size = 0;
        }
        Err(e) => {
            eprintln!("log rotate reopen {} failed: {}", base.display(), e);
            // 避免后续每一行都反复触发 rotate 冲掉历史轮转文件
            st.size = 0;
        }
    }
}

fn with_suffix(p: &Path, i: usize) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(format!(".{}", i));
    PathBuf::from(s)
}

fn write_level(lv: u8, name: &str, msg: &str) {
    let logger = match LOGGER.get() {
        Some(l) => l,
        None => {
            eprintln!("{} {} {}", now_ms_str(), name, msg);
            return;
        }
    };
    if lv < logger.level {
        return;
    }
    let line = format!("{} {} {}\n", now_ms_str(), name, msg);
    if let Some(m) = &logger.file {
        if let Ok(mut st) = m.lock() {
            let need = line.len() as u64;
            if st.size + need > logger.max_size {
                rotate(&mut st, logger.keep);
            }
            if st.f.write_all(line.as_bytes()).is_ok() {
                let _ = st.f.flush();
                st.size += need;
            }
        }
    }
    if logger.stderr {
        eprint!("{}", line);
    }
}

pub fn debug(msg: impl AsRef<str>) {
    write_level(LV_DEBUG, "DEBUG", msg.as_ref());
}
pub fn info(msg: impl AsRef<str>) {
    write_level(LV_INFO, "INFO", msg.as_ref());
}
pub fn warn(msg: impl AsRef<str>) {
    write_level(LV_WARN, "WARN", msg.as_ref());
}
pub fn error(msg: impl AsRef<str>) {
    write_level(LV_ERROR, "ERROR", msg.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn normal_ascii_qname_is_borrowed_unchanged() {
        let s = "www.example.com.";
        assert!(matches!(escape_field(s), Cow::Borrowed(_)));
        assert_eq!(escape_field(s), s);
    }

    #[test]
    fn raw_binary_qname_is_escaped_to_single_safe_token() {
        // 生产 2.1 实际出现的字节：裸空格 + 0x06 + U+FFFD(EF BF BD) + 0x01
        let raw = "b._dns-sd._udp. \u{0006}\u{fffd}\u{0001}.";
        let got = escape_field(raw);
        assert_eq!(
            got,
            "b._dns-sd._udp.\\032\\006\\239\\191\\189\\001."
        );
        assert!(!got.contains(' '));
        assert!(!got.chars().any(|c| c.is_control() || !c.is_ascii()));
        // 转义后能按空白重新切成原来的 key=value 字段形态
        let line = format!("qname={} type=12", got);
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 2);
        assert!(fields[0].starts_with("qname=b._dns-sd._udp.\\032"));
    }

    #[test]
    fn newlines_tabs_backslash_and_delete_are_neutralized() {
        let raw = "a\nb\rc\td\\e\u{007f}";
        let got = escape_field(raw);
        assert_eq!(got, "a\\010b\\013c\\009d\\\\e\\127");
        assert!(!got.contains('\n') && !got.contains('\r') && !got.contains('\t') && !got.contains('\u{007f}'));
    }
}
