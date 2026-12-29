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
use std::sync::atomic::{AtomicBool, Ordering};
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
/// 周期清理：最多每小时按 keep_days / max_total 清理一次（写入路径的兜底节流）。
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);
/// v1.1.8：独立维护线程的巡检周期。无论有没有新失败样本写入，都按此周期清理过期/超额文件。
const MAINTENANCE_TICK: Duration = Duration::from_secs(60);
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
    let max_total = max_total_mb.saturating_mul(1024 * 1024);
    cleanup(&dir, keep_days, max_total);
    let state = State {
        dir,
        per_min,
        keep_days,
        max_total,
        recent: VecDeque::new(),
        seen: HashMap::new(),
        last_cleanup: Instant::now(),
        writes: 0,
        skipped: 0,
    };
    if ST.set(Mutex::new(state)).is_err() {
        return; // 已在运行，不重复起维护线程
    }
    // v1.1.8 BUG修复：保留期/总量清理不能只依赖 dump() 写入触发。
    // 独立后台线程每60秒巡检一次；即使几天没有任何新失败样本，过期文件也会在到期后≤60秒被删除。
    let spawned = std::thread::Builder::new()
        .name("failclean".to_string())
        .spawn(|| loop {
            std::thread::sleep(MAINTENANCE_TICK);
            maintenance_tick();
        });
    if let Err(e) = spawned {
        // 极罕见的线程创建失败：仍保留原有“写入时每小时清理”的兜底，不影响DNS转发。
        crate::log::warn(format!(
            "faildump 周期清理线程创建失败: {}；退回仅写入时每小时清理",
            e
        ));
    }
}

/// 一次定时维护：仅短时间持锁读取参数并刷新 last_cleanup，实际目录扫描/删除在锁外执行，
/// 避免慢速 U 盘（/mnt）抖动时阻塞 dump() 所在的 DNS 工作线程。
fn maintenance_tick() {
    static SWEEPING: AtomicBool = AtomicBool::new(false);
    if SWEEPING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let job = ST.get().and_then(|cell| {
        cell.lock().ok().map(|mut st| {
            st.last_cleanup = Instant::now();
            (st.dir.clone(), st.keep_days, st.max_total)
        })
    });
    if let Some((dir, keep_days, max_total)) = job {
        cleanup(&dir, keep_days, max_total);
    }
    SWEEPING.store(false, Ordering::Release);
}

#[cfg(test)]
fn maintenance_sweep(st: &mut State) {
    st.last_cleanup = Instant::now();
    cleanup(&st.dir, st.keep_days, st.max_total);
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

    // 闸 0：同名同类型查询每小时只留一条（大小写不敏感，防止 0x20 大小写随机化绕过限流）
    let key = format!("{}|{}", crate::dns::normalize_domain(qname), qtype);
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
    if !ok {
        st.recent.pop_back();
        return false;
    }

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

    // 时间触发的定期清理：锁外执行 fs 遍历/删除，不阻塞其它线程。
    let do_cleanup = if cleanup_due(st.last_cleanup, now) {
        st.last_cleanup = now;
        Some((st.dir.clone(), st.keep_days, st.max_total))
    } else {
        None
    };
    if st.skipped > 0 && st.writes % 200 == 0 {
        crate::log::debug(format!(
            "faildump 已写入 {} 个样本，因限流跳过 {} 个（目录 {}）",
            st.writes,
            st.skipped,
            st.dir.display()
        ));
    }
    drop(st);
    if let Some((dir, keep_days, max_total)) = do_cleanup {
        cleanup(&dir, keep_days, max_total);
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
            if age > Duration::from_secs(keep_days.saturating_mul(86400)) {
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

    #[test]
    fn periodic_maintenance_deletes_expired_without_any_new_dump() {
        use std::time::UNIX_EPOCH;
        let tag = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mosdns-rs-faildump-test-{}-{}",
            std::process::id(),
            tag
        ));
        fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old-expired.txt");
        let fresh = dir.join("fresh-kept.txt");
        fs::write(&old, b"old-expired-sentinel").unwrap();
        fs::write(&fresh, b"fresh-sentinel").unwrap();
        // 把 old 的 mtime 调到4天前（保留期3天），fresh 保持现在。纯 std，无额外依赖。
        let old_time = SystemTime::now()
            .checked_sub(Duration::from_secs(4 * 86400))
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        let mut st = State {
            dir: dir.clone(),
            per_min: 20,
            keep_days: 3,
            max_total: 1024 * 1024,
            recent: VecDeque::new(),
            seen: HashMap::new(),
            last_cleanup: Instant::now(),
            writes: 0,
            skipped: 0,
        };
        // 关键：不调用 dump()、不增加 writes，只执行后台线程同一套维护函数。
        maintenance_sweep(&mut st);
        assert!(!old.exists(), "mtime超过keep_days的样本必须在无新dump时也被清理");
        assert!(fresh.exists(), "未超期样本必须保留");
        assert_eq!(st.writes, 0, "周期维护不依赖写入次数");
        assert!(
            st.last_cleanup.elapsed() < Duration::from_secs(5),
            "维护完成后应刷新last_cleanup，写入路径无需重复清理"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_huge_keep_days_does_not_overflow() {
        let tag = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mosdns-rs-faildump-overflow-{}-{}",
            std::process::id(),
            tag
        ));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("keep.txt");
        fs::write(&f, b"keep").unwrap();
        cleanup(&dir, u64::MAX, 1024 * 1024);
        assert!(f.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
