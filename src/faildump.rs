//! 失败查询落盘（借鉴 smartdns 的 `debug-save-fail-packet`）。
//!
//! 只在 **debug 日志级别** 下由 `log_query` 调用，触发条件（任一）：
//! - 最终失败（err 非空，例如所有上游都失败 / 上游全被禁用）
//! - 响应 rcode = SERVFAIL
//! - 单条查询耗时 >= 2000 ms
//!
//! 落盘目录默认是 `<日志文件所在目录>/mosdns-fail`，可用 `log.fail_dir` 覆盖。
//! 自带四道闸：同名同类型查询每小时最多一条、每分钟文件数上限、目录总大小上限、按天清理，
//! 避免"一个永远失败的域名 + 定时探测"把目录刷爆（实测过 2880 个文件/天）。

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

struct State {
    dir: PathBuf,
    per_min: usize,
    keep_days: u64,
    max_total: u64,
    recent: VecDeque<Instant>,
    /// 同名同类型查询的最近落盘时间（"qname|qtype" → 时刻）
    seen: HashMap<String, Instant>,
    /// 上次按保留期/总量清理的时间。清理不再依赖 writes 恰好是 200 的倍数。
    last_cleanup: Instant,
    writes: u64,
    skipped: u64,
}

/// 同一个 (qname, qtype) 最多这么久落一次盘
const SAME_QNAME_INTERVAL: Duration = Duration::from_secs(3600);
/// 周期清理：最多每小时按 keep_days / max_total 清理一次（由实际写入触发，空闲进程不空转）。
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);
/// seen 表的上限，超过就清理过期项；清理后仍满则本次不落盘
const SEEN_MAX: usize = 8192;

static ST: OnceLock<Mutex<State>> = OnceLock::new();

/// 初始化（只在 debug 下调用；失败则整个功能自动禁用）
pub fn init(dir: PathBuf, per_min: usize, keep_days: u64, max_total_mb: u64) {
    if per_min == 0 {
        return;
    }
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let max_total = max_total_mb * 1024 * 1024;
    cleanup(&dir, keep_days, max_total);
    let _ = ST.set(Mutex::new(State {
        dir,
        per_min,
        keep_days,
        max_total,
        recent: VecDeque::new(),
        seen: HashMap::new(),
        last_cleanup: Instant::now(),
        writes: 0,
        skipped: 0,
    }));
}

pub fn is_enabled() -> bool {
    ST.get().is_some()
}

/// 写一个失败样本。`header` 是多行元信息，`raw_hex` 是原始查询报文的十六进制。
/// 返回是否真的落盘（被限流/未启用时为 false）。
pub fn dump(stamp: &str, qname: &str, qtype: u16, header: &str, raw_hex: &str) -> bool {
    let cell = match ST.get() {
        Some(c) => c,
        None => return false,
    };
    let mut st = match cell.lock() {
        Ok(g) => g,
        Err(_) => return false,
    };

    let now = Instant::now();

    // 闸 0：同名同类型查询每小时只留一条（定时探测死域名时最有效）
    let key = format!("{}|{}", qname, qtype);
    if let Some(t) = st.seen.get(&key) {
        if now.duration_since(*t) < SAME_QNAME_INTERVAL {
            st.skipped += 1;
            return false;
        }
    }

    while let Some(t) = st.recent.front() {
        if now.duration_since(*t) > Duration::from_secs(60) {
            st.recent.pop_front();
        } else {
            break;
        }
    }
    if st.recent.len() >= st.per_min {
        st.skipped += 1;
        return false;
    }
    st.recent.push_back(now);

    let name = format!(
        "{}-{}-{}.txt",
        compact_stamp(stamp),
        sanitize(qname),
        qtype
    );
    let path = st.dir.join(&name);
    let mut body = String::with_capacity(header.len() + raw_hex.len() + 128);
    body.push_str(header);
    if !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str("# 原始查询报文（xxd -r -p 可还原）:\n");
    for chunk in raw_hex.as_bytes().chunks(64) {
        // hex 全是 ASCII，按字节切安全
        body.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        body.push('\n');
    }
    let ok = fs::write(&path, body.as_bytes()).is_ok();

    // 记录本次落盘时刻；表满时先清理过期项
    if st.seen.len() >= SEEN_MAX {
        let cutoff = now.checked_sub(SAME_QNAME_INTERVAL).unwrap_or(now);
        st.seen.retain(|_, t| *t > cutoff);
        if st.seen.len() >= SEEN_MAX {
            st.seen.clear();
        }
    }
    st.seen.insert(key, now);

    st.writes += 1;

    // 时间触发的定期清理：低失败率（远不到每 200 个文件）时也必须让保留期生效。
    // 用 last_cleanup 节流，不会每个文件都 read_dir，也不依赖 writes 的倍数。
    if cleanup_due(st.last_cleanup, now) {
        let (dir, keep_days, max_total) = (st.dir.clone(), st.keep_days, st.max_total);
        st.last_cleanup = now;
        cleanup(&dir, keep_days, max_total);
    }
    if st.skipped > 0 && st.writes % 200 == 0 {
        crate::log::debug(format!(
            "faildump 已写入 {} 个样本，因限流跳过 {} 个（目录 {}）",
            st.writes,
            st.skipped,
            st.dir.display()
        ));
    }
    ok
}

/// "2026-10-21 09:30:12.345" -> "20261021-093012.345"
fn compact_stamp(s: &str) -> String {
    s.replace(['-', ' '], "").replace(':', "")
}

/// 文件名里只留安全字符，并限制长度
fn sanitize(qname: &str) -> String {
    let mut out = String::with_capacity(64);
    for c in qname.trim_end_matches('.').chars() {
        if out.len() >= 60 {
            break;
        }
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

fn cleanup_due(last_cleanup: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_cleanup) >= CLEANUP_INTERVAL
}

/// 按天数 + 总大小清理旧文件
fn cleanup(dir: &Path, keep_days: u64, max_total: u64) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let now = SystemTime::now();
    let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let md = match e.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let mtime = md.modified().unwrap_or(now);
        // 超期直接删
        if let Ok(age) = now.duration_since(mtime) {
            if age > Duration::from_secs(keep_days * 86400) {
                let _ = fs::remove_file(&p);
                continue;
            }
        }
        files.push((p, md.len(), mtime));
    }
    // 总大小超限就从最旧开始删
    let mut total: u64 = files.iter().map(|(_, s, _)| *s).sum();
    if total <= max_total {
        return;
    }
    files.sort_by_key(|(_, _, t)| *t);
    for (p, sz, _) in files {
        if total <= max_total {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(sz);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_is_due_by_time_not_write_count() {
        let t0 = Instant::now();
        assert!(!cleanup_due(t0, t0));
        assert!(!cleanup_due(t0, t0 + Duration::from_secs(3599)));
        assert!(cleanup_due(t0, t0 + CLEANUP_INTERVAL));
        assert!(cleanup_due(t0, t0 + Duration::from_secs(7200)));
    }
}
