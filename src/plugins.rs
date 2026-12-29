//! Plugins: cache / hosts / redirect / forward / ipset / ttl / black_hole /
//! prefer_ipv4 / fallback, plus matchers qname / qtype / client_ip / resp_ip.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::dns::*;
use crate::domain::{DomainSet, HostsMap, IpSet, RedirectMap};
use crate::engine::*;
use crate::log;

static RAND_ID: AtomicU16 = AtomicU16::new(0);
static SEQ: AtomicU64 = AtomicU64::new(0);

/// 拆分 "host[:port][/path]"，返回 (host, port, path)
fn split_url_host_path(s: &str, default_port: u16) -> Result<(String, u16, String), String> {
    let (host_port, path) = match s.find('/') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, "/dns-query"),
    };
    let (host, port) = split_host_port(host_port, default_port)?;
    Ok((host, port, path.to_string()))
}

/// 拆分 "host[:port]" / "[v6][:port]"，没有端口时用默认值。
fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() {
        return Err("empty upstream host".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        // [v6]:port 或 [v6]
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid upstream addr [{}]", s))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| format!("invalid port in [{}]", s))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    if s.matches(':').count() == 1 {
        let (host, p) = s.rsplit_once(':').unwrap();
        let port = p
            .parse()
            .map_err(|_| format!("invalid port in [{}]", s))?;
        return Ok((host.to_string(), port));
    }
    // 多个冒号视为裸 IPv6，无端口
    Ok((s.to_string(), default_port))
}

/// 轻量随机（用于上游起点选择），不追求密码学强度。
fn rand_usize(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(1);
    let c = SEQ.fetch_add(1, Ordering::Relaxed);
    ((nanos ^ (c.wrapping_mul(0x9E3779B97F4A7C15))) as usize) % n
}

fn next_id() -> u16 {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(1);
    let v = RAND_ID.fetch_add(1, Ordering::Relaxed);
    seed.wrapping_add(v.wrapping_mul(0x9E37)) | 1
}

// ==================== cache ====================

struct CacheEntry {
    msg: Msg,
    stored: Instant,
    expire: Instant,
    cache_expire: Instant,
    used: u64,
}

/// lazy 后台刷新线程池：并发上限固定，替代「每次缓存过期命中就 spawn 一个线程」。
pub const LAZY_WORKERS: usize = 8;
/// 等待队列上限：池满时新刷新直接丢弃（不占线程/内存），下一次过期命中还会再尝试调度。
pub const LAZY_QUEUE_CAP: usize = 1024;

struct LazyJob {
    key: Vec<u8>,
    ctx: QCtx,
    next: Walker,
}

#[derive(Default)]
struct LazyState {
    queue: VecDeque<LazyJob>,
    /// 已入队或正在刷新的 cache key；同一个 key 只允许一个后台任务。
    inflight: HashSet<Vec<u8>>,
}

pub struct Cache {
    size: usize,
    lazy_ttl: u32,
    inner: Mutex<HashMap<Vec<u8>, CacheEntry>>,
    lazy: Mutex<LazyState>,
    lazy_cv: Condvar,
    /// v1.1.7 轻量观测：队列满丢弃的刷新总数 / 队列历史最高水位（不增加热路径日志，只在丢弃时打点）。
    lazy_dropped: AtomicU64,
    lazy_max_queue: AtomicUsize,
}

fn msg_key(q: &Msg) -> Option<Vec<u8>> {
    if q.is_response() || q.opcode() != 0 || q.question.len() != 1 {
        return None;
    }
    let mut bits = 0u8;
    if q.ad() {
        bits |= 1;
    }
    if q.cd() {
        bits |= 2;
    }
    if q.is_edns0_do() {
        bits |= 4;
    }
    let qq = &q.question[0];
    let mut key = Vec::with_capacity(7 + qq.name.len());
    key.push(bits);
    key.extend_from_slice(&qq.qtype.to_be_bytes());
    key.extend_from_slice(&qq.qclass.to_be_bytes());
    // RFC 1035: DNS 域名大小写不敏感；若存在原始 wire label 则直接按字节做 ASCII 小写，
    // 既保证 cache key 大小写一致，也避免 non-UTF8 字节有损替换带来的碰撞。
    if !qq.raw_labels.is_empty() {
        for lab in &qq.raw_labels {
            key.push(lab.len().min(63) as u8);
            for &b in lab {
                key.push(b.to_ascii_lowercase());
            }
        }
        key.push(0);
    } else {
        let norm = normalize_domain(&qq.name);
        if !norm.is_empty() {
            for lab in norm.split('.') {
                let bs = lab.as_bytes();
                key.push(bs.len().min(63) as u8);
                key.extend_from_slice(bs);
            }
        }
        key.push(0);
    }
    Some(key)
}


impl Cache {
    pub fn new(size: usize, lazy_ttl: u32) -> Arc<Cache> {
        let size = if size == 0 { 1024 } else { size };
        let cache = Arc::new(Cache {
            size,
            lazy_ttl,
            inner: Mutex::new(HashMap::new()),
            lazy: Mutex::new(LazyState::default()),
            lazy_cv: Condvar::new(),
            lazy_dropped: AtomicU64::new(0),
            lazy_max_queue: AtomicUsize::new(0),
        });
        if lazy_ttl > 0 {
            for i in 0..LAZY_WORKERS {
                let weak = Arc::downgrade(&cache);
                std::thread::Builder::new()
                    .name(format!("lazy-{}", i))
                    .spawn(move || Cache::lazy_worker(weak))
                    .expect("spawn lazy refresh worker");
            }
        }
        cache
    }

    fn get(&self, key: &[u8], now: Instant) -> (Option<(Msg, Instant)>, bool) {
        let mut g = self.inner.lock().unwrap();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        if let Some(e) = g.get_mut(key) {
            e.used = seq;
            if now < e.expire {
                return (Some((e.msg.clone(), e.stored)), false);
            }
            if self.lazy_ttl > 0 && now < e.cache_expire {
                return (Some((e.msg.clone(), e.stored)), true);
            }
            g.remove(key);
            return (None, false);
        }
        (None, false)
    }

    fn store(&self, key: Vec<u8>, msg: Msg, msg_ttl: u64, cache_ttl: u64) {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        if g.len() >= self.size && !g.contains_key(&key) {
            // evict least recently used 10% (min 1)
            let mut items: Vec<(Vec<u8>, u64)> = g.iter().map(|(k, v)| (k.clone(), v.used)).collect();
            items.sort_by_key(|(_, u)| *u);
            let n = (self.size / 10).max(1).min(items.len());
            for (k, _) in items.into_iter().take(n) {
                g.remove(&k);
            }
        }
        g.insert(
            key,
            CacheEntry {
                msg,
                stored: now,
                expire: now + Duration::from_secs(msg_ttl),
                cache_expire: now + Duration::from_secs(cache_ttl),
                used: SEQ.fetch_add(1, Ordering::Relaxed),
            },
        );
    }

    fn save(&self, key: &[u8], r: &Msg) {
        if r.flags & FLAG_TC != 0 {
            return;
        }
        let (msg_ttl, cache_ttl) = match r.rcode() {
            RCODE_NXDOMAIN => (30u64, 30u64),
            RCODE_SERVFAIL => (5, 5),
            RCODE_NOERROR => {
                let min_ttl = r.minimal_ttl() as u64;
                if r.answer.is_empty() {
                    let t = min_ttl.min(300);
                    (t, t)
                } else if self.lazy_ttl > 0 {
                    (min_ttl, min_ttl.max(self.lazy_ttl as u64))
                } else {
                    (min_ttl, min_ttl)
                }
            }
            _ => return,
        };
        if msg_ttl == 0 || cache_ttl == 0 {
            return;
        }
        self.store(key.to_vec(), r.copy_no_opt(), msg_ttl, cache_ttl);
    }
}

impl RExec for Cache {
    fn exec(&self, ctx: &mut QCtx, next: &Walker) -> Res {
        let key = match msg_key(&ctx.q) {
            Some(k) => k,
            None => return next.exec_next(ctx),
        };
        let now = Instant::now();
        let (cached, lazy) = self.get(&key, now);
        let mut hit = false;
        if cached.is_some() {
            ctx.note(if lazy { "cache_lazy" } else { "cache_hit" });
        } else {
            ctx.note("cache_miss");
        }
        if let Some((mut m, stored)) = cached {
            if lazy {
                m.set_ttl(5);
            } else {
                let elapsed = now.saturating_duration_since(stored).as_secs() as u32;
                m.subtract_ttl(elapsed);
            }
            m.id = ctx.q.id;
            // 与 mosdns v5.2.0+ 对齐：缓存命中时不再打乱 A/AAAA 顺序（v5.1.3 的 shuffleIP 已被上游删除）
            ctx.set_resp(m);
            hit = true;
            if lazy {
                // ★ 关键：后台刷新的上下文不能带这次的旧响应。
                //   否则链路里第一个 `has_resp -> accept` 会直接短路，
                //   变成"假刷新"（不查上游，还把旧响应重新存回去 → 条目永远卡在 TTL=5）。
                //   对齐上游 mosdns：它在 SetResponse 之前就 qCtx.Copy()，副本里 R() 为 nil。
                let mut refresh_ctx = ctx.copy_ctx();
                refresh_ctx.r = None;
                refresh_ctx.resp_gen = 0;
                refresh_ctx.attempts.clear();
                self.schedule_lazy_update(key.clone(), refresh_ctx, next.clone());
            }
        }

        let gen_before = ctx.resp_gen;
        let r = next.exec_next(ctx);
        if ctx.r.is_some() && (!hit || ctx.resp_gen != gen_before) {
            let resp = ctx.r.as_ref().unwrap().clone();
            self.save(&key, &resp);
        }
        r
    }
}

impl Cache {
    /// 只把刷新任务放进有界队列；队列满时放弃本次后台刷新（客户端旧值已返回），
    /// 不创建线程。inflight 把同一 cache key 的并发命中合并成一次刷新。
    fn schedule_lazy_update(&self, key: Vec<u8>, ctx: QCtx, next: Walker) {
        let mut st = match self.lazy.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if !st.inflight.insert(key.clone()) {
            return; // already queued or updating
        }
        if st.queue.len() >= LAZY_QUEUE_CAP {
            st.inflight.remove(&key); // 允许下一次命中再尝试
            drop(st); // 先释放队列锁，再做计数/可观测日志
            let dropped = self.lazy_dropped.fetch_add(1, Ordering::Relaxed) + 1;
            // 第一次丢弃与之后每100次记录一条，避免队列饱和时反而刷爆日志。
            if dropped == 1 || dropped % 100 == 0 {
                crate::log::debug(format!(
                    "lazy refresh queue full: dropped {} refresh(es) total (cap={}, max_queue_depth={})",
                    dropped,
                    LAZY_QUEUE_CAP,
                    self.lazy_max_queue.load(Ordering::Relaxed)
                ));
            }
            return;
        }
        st.queue.push_back(LazyJob { key, ctx, next });
        let depth = st.queue.len();
        self.lazy_max_queue.fetch_max(depth, Ordering::Relaxed);
        drop(st);
        self.lazy_cv.notify_one();
    }

    fn lazy_worker(weak: Weak<Cache>) {
        loop {
            let cache = match weak.upgrade() {
                Some(c) => c,
                None => return,
            };
            let job = {
                let mut st = match cache.lazy.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                if st.queue.is_empty() {
                    // 最多等 500ms 就释放 Arc 再检查 Cache 是否已销毁，避免退出时残留线程。
                    match cache.lazy_cv.wait_timeout(st, Duration::from_millis(500)) {
                        Ok((ng, _)) => st = ng,
                        Err(_) => return,
                    }
                }
                st.queue.pop_front()
            };
            if let Some(job) = job {
                let key = job.key.clone();
                cache.run_lazy_update(job.key, job.ctx, job.next);
                if let Ok(mut st) = cache.lazy.lock() {
                    st.inflight.remove(&key);
                }
            }
        }
    }

    fn run_lazy_update(&self, key: Vec<u8>, mut ctx: QCtx, next: Walker) {
        ctx.deadline = Instant::now() + Duration::from_secs(5);
        let qname = ctx
            .q
            .question
            .first()
            .map(|x| x.name.clone())
            .unwrap_or_default();
        let qname_log = crate::log::escape_field(&qname);
        if crate::log::enabled(crate::log::LV_DEBUG) {
            crate::log::debug(format!("start lazy cache update for {}", qname_log));
        }
        let gen_before = ctx.resp_gen;
        let r = next.exec_next(&mut ctx);
        match (&r, &ctx.r) {
            // 只有这次刷新真的产生了新响应才写回；否则不能动旧条目（否则会把寿命续上）
            (Ok(()), Some(resp)) if ctx.resp_gen != gen_before => {
                self.save(&key, resp);
                if crate::log::enabled(crate::log::LV_DEBUG) {
                    crate::log::debug(format!("lazy cache updated for {}", qname_log));
                }
            }
            (Ok(()), _) => {
                if crate::log::enabled(crate::log::LV_DEBUG) {
                    crate::log::debug(format!(
                        "lazy update produced no new response for {}, keep stale entry",
                        qname_log
                    ));
                }
            }
            (Err(e), _) => {
                // 对齐 Go 版的 "failed to update lazy cache" 可观测性
                if crate::log::enabled(crate::log::LV_DEBUG) {
                    crate::log::debug(format!(
                        "cache failed to update lazy cache for {}: {}",
                        qname_log, e
                    ));
                }
            }
            _ => {}
        }
    }
}

// ==================== hosts ====================

pub struct Hosts {
    pub map: HostsMap,
}

impl Exec for Hosts {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        if ctx.q.question.len() != 1 {
            return Ok(());
        }
        let (name, qtype) = {
            let q = &ctx.q.question[0];
            if q.qclass != CLASS_IN || (q.qtype != TYPE_A && q.qtype != TYPE_AAAA) {
                return Ok(());
            }
            (q.name.clone(), q.qtype)
        };
        let (v4, v6) = match self.map.lookup(&name) {
            Some(e) => e,
            None => return Ok(()),
        };
        let (v4, v6) = (v4.clone(), v6.clone());
        if v4.is_empty() && v6.is_empty() {
            return Ok(());
        }
        ctx.note("hosts");
        let mut r = ctx.q.set_reply(RCODE_NOERROR);
        if qtype == TYPE_A && !v4.is_empty() {
            for ip in &v4 {
                r.answer.push(RR {
                    name: name.clone(),
                    rtype: TYPE_A,
                    class: CLASS_IN,
                    ttl: 10,
                    rdata: RData::A(*ip),
                });
            }
        } else if qtype == TYPE_AAAA && !v6.is_empty() {
            for ip in &v6 {
                r.answer.push(RR {
                    name: name.clone(),
                    rtype: TYPE_AAAA,
                    class: CLASS_IN,
                    ttl: 10,
                    rdata: RData::Aaaa(*ip),
                });
            }
        }
        if r.answer.is_empty() {
            r.ns.push(fake_soa(&name));
        }
        ctx.set_resp(r);
        Ok(())
    }
}

// ==================== redirect ====================

pub struct Redirect {
    pub map: RedirectMap,
}

impl RExec for Redirect {
    fn exec(&self, ctx: &mut QCtx, next: &Walker) -> Res {
        if ctx.q.question.len() != 1 || ctx.q.question[0].qclass != CLASS_IN {
            return next.exec_next(ctx);
        }
        let org_name = ctx.q.question[0].name.clone();
        let org_raw_labels = ctx.q.question[0].raw_labels.clone();
        let target = match self.map.lookup(&org_name) {
            Some(t) => t.clone(),
            None => return next.exec_next(ctx),
        };
        ctx.note_f(|| format!("redirect->{}", target));
        ctx.q.question[0].name = target.clone();
        ctx.q.question[0].raw_labels.clear();
        let r = next.exec_next(ctx);
        // 无论下游成功与否，均恢复原始请求域名与 wire label（保证错误回包/日志/faildump 一致）
        ctx.q.question[0].name = org_name.clone();
        ctx.q.question[0].raw_labels = org_raw_labels.clone();
        if let Some(resp) = ctx.r.as_mut() {
            for q in resp.question.iter_mut() {
                if q.name.eq_ignore_ascii_case(&target) {
                    q.name = org_name.clone();
                    q.raw_labels = org_raw_labels.clone();
                }
            }
            let cname = RR {
                name: org_name,
                rtype: TYPE_CNAME,
                class: CLASS_IN,
                ttl: 1,
                rdata: RData::Name(target),
            };
            resp.answer.insert(0, cname);
        }
        r
    }
}

// ==================== forward ====================

/// 每个上游的通用选项（对齐 mosdns 的 UpstreamConfig）
#[derive(Clone, Default)]
pub struct UpOpts {
    pub server_name: Option<String>,
    pub bootstrap: Option<String>,
    pub http3: bool,
    pub insecure: bool,
    /// 空闲多久后丢弃长连接；None = 用协议默认（TCP/DoT 10s，DoH/H3/DoQ 30s）
    pub idle: Option<Duration>,
    /// DoH 每上游在途请求上限（v1.1.7 可配；None = 默认 DOH_MAX_INFLIGHT=4）
    pub max_inflight: Option<usize>,
}

#[derive(Clone)]
pub enum Upstream {
    Udp(SocketAddr),
    Tcp {
        addr: SocketAddr,
        idle: Duration,
        pool: Arc<Mutex<Vec<(TcpStream, Instant)>>>,
    },
    /// DNS over QUIC（RFC 9250）
    Doq(Arc<crate::doq::DoqUpstream>),
    /// DNS over TLS（RFC 7858）
    Tls(Arc<crate::dot::DotUpstream>),
    /// DNS over HTTPS（RFC 8484，HTTP/2）
    Https(Arc<crate::doh::DohUpstream>),
    /// DNS over HTTPS over HTTP/3（DoH3）
    Https3(Arc<crate::doh3::DohH3Upstream>),
}

impl Upstream {
    pub fn parse(addr: &str) -> Result<Upstream, String> {
        Upstream::parse_full(addr, None)
    }

    pub fn parse_full(addr: &str, server_name: Option<&str>) -> Result<Upstream, String> {
        Upstream::parse_ex(
            addr,
            &UpOpts {
                server_name: server_name.map(|s| s.to_string()),
                ..Default::default()
            },
        )
    }

    pub fn parse_ex(addr: &str, opts: &UpOpts) -> Result<Upstream, String> {
        let server_name = opts.server_name.as_deref();
        let bootstrap = opts.bootstrap.as_deref();
        let http3 = opts.http3;
        let insecure = opts.insecure;
        let (scheme, rest) = match addr.split_once("://") {
            Some((s, r)) => (s, r),
            None => ("udp", addr),
        };
        // DoQ：允许写主机名（懒解析），默认端口 853
        if scheme == "quic" || scheme == "doq" {
            let (host, port) = split_host_port(rest, 853)?;
            let idle = opts.idle.unwrap_or(DEFAULT_IDLE_QUIC);
            let u = crate::doq::DoqUpstream::new(&host, port, server_name, insecure, idle, bootstrap)?;
            return Ok(Upstream::Doq(u));
        }
        // DoT：默认端口 853，SNI 默认取 host
        if scheme == "tls" || scheme == "dot" {
            let (host, port) = split_host_port(rest, 853)?;
            let idle = opts.idle.unwrap_or(DEFAULT_IDLE_STREAM);
            let u = crate::dot::DotUpstream::new(&host, port, server_name, bootstrap, insecure, idle)?;
            return Ok(Upstream::Tls(u));
        }
        // DoH3：h3:// 是 https+enable_http3 的简写（对齐官方 helper protocol）
        if scheme == "h3" || (scheme == "https" && http3) {
            let (host, port, path) = split_url_host_path(rest, 443)?;
            let idle = opts.idle.unwrap_or(DEFAULT_IDLE_HTTP);
            let u = crate::doh3::DohH3Upstream::new(&host, port, &path, bootstrap, insecure, idle)?;
            return Ok(Upstream::Https3(u));
        }
        // DoH：默认端口 443，路径取自 URL，HTTP/2
        if scheme == "https" || scheme == "h2" {
            let (host, port, path) = split_url_host_path(rest, 443)?;
            let idle = opts.idle.unwrap_or(DEFAULT_IDLE_HTTP);
            let max_inflight = opts.max_inflight.unwrap_or(crate::doh::DOH_MAX_INFLIGHT);
            let u = crate::doh::DohUpstream::new(
                &host,
                port,
                &path,
                bootstrap,
                insecure,
                idle,
                max_inflight,
            )?;
            return Ok(Upstream::Https(u));
        }
        let sa: SocketAddr = match rest.parse() {
            Ok(sa) => sa,
            Err(_) => {
                let host = rest.trim_start_matches('[').trim_end_matches(']');
                let ip: IpAddr = host
                    .parse()
                    .map_err(|_| format!("invalid upstream addr [{}]", addr))?;
                SocketAddr::new(ip, 53)
            }
        };
        match scheme {
            "udp" => Ok(Upstream::Udp(sa)),
            "tcp" => Ok(Upstream::Tcp {
                addr: sa,
                idle: opts.idle.unwrap_or(DEFAULT_IDLE_STREAM),
                pool: Arc::new(Mutex::new(Vec::new())),
            }),
            other => Err(format!(
                "unsupported upstream scheme [{}] (supported: udp / tcp / tls / https / h3 / quic)",
                other
            )),
        }
    }

    /// 用于日志/轨迹的可读名字
    pub fn name(&self) -> String {
        match self {
            Upstream::Udp(sa) => format!("udp://{}", sa),
            Upstream::Tcp { addr, .. } => format!("tcp://{}", addr),
            Upstream::Doq(u) => u.addr_desc(),
            Upstream::Tls(u) => u.addr_desc(),
            Upstream::Https(u) => u.addr_desc(),
            Upstream::Https3(u) => u.addr_desc(),
        }
    }

    fn query(&self, q: &Msg, timeout: Duration) -> Res<Msg> {
        match self {
            Upstream::Udp(sa) => query_udp(*sa, q, timeout),
            Upstream::Tcp { addr, idle, pool } => {
                query_tcp_pooled(*addr, pool, *idle, q, timeout)
            }
            Upstream::Doq(u) => u.query(q, timeout),
            Upstream::Tls(u) => u.query(q, timeout),
            Upstream::Https(u) => u.query(q, timeout),
            Upstream::Https3(u) => u.query(q, timeout),
        }
    }
}

/// TCP 连接空闲超过这个时间就不再复用（原版 mosdns 默认 idle_timeout 60s，这里取 55s 留余量）。
/// mosdns 的 defaultIdleTimeout（TCP/DoT）
pub const DEFAULT_IDLE_STREAM: Duration = Duration::from_secs(10);
/// mosdns 的 DoH idleConnTimeout 默认值（DoH/H3/DoQ 沿用）
pub const DEFAULT_IDLE_HTTP: Duration = Duration::from_secs(30);
pub const DEFAULT_IDLE_QUIC: Duration = Duration::from_secs(30);
const TCP_POOL_MAX: usize = 8;

fn query_udp(addr: SocketAddr, q: &Msg, timeout: Duration) -> Res<Msg> {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).map_err(|e| format!("udp bind: {}", e))?;
    // connect 一下（不发包）：这样 ICMP 端口不可达会立刻变成 ECONNREFUSED，
    // 死上游能毫秒级判死，而不是干等满超时；内核也会过滤掉其它来源的回包。
    sock.connect(addr)
        .map_err(|e| format!("udp connect {}: {}", addr, e))?;
    let mut q2 = q.clone();
    q2.id = next_id();
    let bytes = q2.pack();
    sock.send(&bytes)
        .map_err(|e| format!("udp send: {}", e))?;

    // 与 smartdns 的 500ms 切片对齐：500ms 没收到应答就重发同一份报文（同一 ID，迟到的应答仍能匹配），
    // 总超时仍然由调用方给出的 timeout 控制。
    const RESEND_EVERY: Duration = Duration::from_millis(500);
    let start = Instant::now();
    let mut last_send = start;
    let mut buf = vec![0u8; 65535];
    loop {
        let now = Instant::now();
        let elapsed = now.duration_since(start);
        if elapsed >= timeout {
            return Err("udp exchange timeout".to_string());
        }
        if now.duration_since(last_send) >= RESEND_EVERY {
            let _ = sock.send(&bytes);
            last_send = now;
        }
        let slice = Duration::from_millis(200).min(timeout - elapsed);
        sock.set_read_timeout(Some(slice)).ok();
        match sock.recv(&mut buf) {
            Ok(n) => {
                if n < 12 {
                    continue;
                }
                if let Ok(mut r) = Msg::parse(&buf[..n]) {
                    if r.id == q2.id {
                        r.id = q.id;
                        return Ok(r);
                    }
                }
            }
            Err(e) => match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => continue,
                _ => return Err(format!("udp recv: {}", e)),
            },
        }
    }
}

fn tcp_exchange(stream: &mut TcpStream, q: &Msg, deadline: Instant) -> Res<Msg> {
    let rem = || deadline.saturating_duration_since(Instant::now());
    let left = rem();
    if left.is_zero() {
        return Err("upstream read timeout".to_string());
    }
    stream.set_read_timeout(Some(left)).ok();
    stream.set_write_timeout(Some(left)).ok();
    let mut q2 = q.clone();
    q2.id = next_id();
    let bytes = q2.pack();
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(&bytes);
    stream
        .write_all(&framed)
        .map_err(|e| format!("tcp write: {}", e))?;
    // 读一帧；校验 ID 防止复用连接上的迟到/乱序响应导致错答（对齐 dot.rs）
    loop {
        let left = rem();
        if left.is_zero() {
            return Err("upstream read timeout".to_string());
        }
        stream.set_read_timeout(Some(left)).ok();
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut
            {
                "upstream read timeout".to_string()
            } else {
                format!("tcp read len: {}", e)
            }
        })?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len < 12 {
            return Err("tcp response too short".to_string());
        }
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .map_err(|e| format!("tcp read body: {}", e))?;
        if u16::from_be_bytes([buf[0], buf[1]]) != q2.id {
            continue;
        }
        let mut r = Msg::parse(&buf)?;
        r.id = q.id;
        return Ok(r);
    }
}

/// 复用连接（与原版 mosdns 的 idle reuse 行为对齐）；连接失效时用新连接重试一次。
fn query_tcp_pooled(
    addr: SocketAddr,
    pool: &Arc<Mutex<Vec<(TcpStream, Instant)>>>,
    idle: Duration,
    q: &Msg,
    timeout: Duration,
) -> Res<Msg> {
    let deadline = Instant::now() + timeout;
    for attempt in 0..2 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("upstream read timeout".to_string());
        }
        let reused = if attempt == 0 {
            let mut g = match pool.lock() {
                Ok(g) => g,
                Err(_) => return Err("tcp pool poisoned".to_string()),
            };
            let now = Instant::now();
            let mut found = None;
            while let Some((s, idle_since)) = g.pop() {
                let age = now.duration_since(idle_since);
                if age < idle {
                    found = Some(s);
                    break;
                }
                if crate::log::enabled(crate::log::LV_DEBUG) {
                    crate::log::debug(format!(
                        "tcp 池中连接空闲 {:?} ≥ idle_timeout {:?}，丢弃重建",
                        age, idle
                    ));
                }
            }
            found
        } else {
            None
        };

        let (mut stream, was_reused) = match reused {
            Some(s) => (s, true),
            None => (
                TcpStream::connect_timeout(&addr, left)
                    .map_err(|e| format!("tcp connect: {}", e))?,
                false,
            ),
        };

        match tcp_exchange(&mut stream, q, deadline) {
            Ok(r) => {
                if let Ok(mut g) = pool.lock() {
                    if g.len() < TCP_POOL_MAX {
                        g.push((stream, Instant::now()));
                    }
                }
                return Ok(r);
            }
            Err(e) => {
                // 复用的连接可能已被上游关掉：换新连接再试一次
                if was_reused && attempt == 0 {
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err("tcp exchange failed".to_string())
}

#[inline]
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 同一个上游的失败日志限频（60s 一条），避免坏上游刷爆日志
fn log_upstream_fail(name: &str, msg: &str) {
    if !log::enabled(log::LV_WARN) {
        return;
    }
    static LAST: std::sync::OnceLock<Mutex<HashMap<String, u64>>> = std::sync::OnceLock::new();
    let map = LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let now = now_ms();
    if let Ok(mut g) = map.lock() {
        let last = g.entry(name.to_string()).or_insert(0);
        if now.saturating_sub(*last) < FAIL_LOG_INTERVAL_MS {
            return;
        }
        *last = now;
    }
    log::warn(format!("upstream {} 查询失败：{}", name, msg));
}

#[derive(Clone)]
pub struct UpstreamSlot {
    pub up: Upstream,
}

/// 单个上游的超时（沿用 mosdns 的 queryTimeout）
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// 一轮派发后等待多久再重发（smartdns 的 DNS_QUERY_TIMEOUT = 500ms）
const WAVE_INTERVAL: Duration = Duration::from_millis(500);
/// 最多重发几轮（smartdns 是 4 轮 ≈ 2s，之后仍等已派发的响应直到总超时）
const MAX_WAVES: usize = 4;
/// 上游并发上限（用户要求提到 5；官方是 3）
pub const MAX_CONCURRENT: usize = 5;
/// 同一个上游的失败日志最多每 60s 打一条（免得坏上游把日志刷爆）
const FAIL_LOG_INTERVAL_MS: u64 = 60_000;

pub struct Forward {
    pub upstreams: Vec<UpstreamSlot>,
    pub concurrent: usize,
}

/// 一次 forward 的执行过程（只在 debug 下填充，用于日志与失败落盘）
#[derive(Default)]
pub struct ForwardInfo {
    pub winner: String,
    pub waves: u8,
    pub attempts: Vec<String>,
    /// v1.1.7 单飞观测：实际派发次数 / 因已有在途被抑制的重复派发 / 因已回坏 rcode 跳过。
    pub dispatches: u32,
    pub skipped_inflight: u32,
    pub skipped_bad: u32,
}

impl Forward {
    fn exchange(&self, q: &Msg, budget: Duration, info: &mut ForwardInfo) -> Res<Msg> {
        let dbg = crate::log::enabled(crate::log::LV_DEBUG);
        let t0 = Instant::now();
        if self.upstreams.is_empty() {
            return Err("no upstream to exchange".to_string());
        }
        let n = self.upstreams.len();
        let mcq = self.concurrent.max(1).min(MAX_CONCURRENT);
        let take = mcq.min(n);
        let deadline = Instant::now() + budget;

        // 不做"临时禁用"：上游失败就失败，反正其它上游会先答；
        // 全部失败时也只是多等一轮预算（deadline），不会静默丢弃查询。
        let mut cand: Vec<usize> = (0..n).collect();
        let _ = now_ms(); // 保持 now_ms 的其他用途不变
        let start = rand_usize(cand.len());
        let picked: Vec<usize> = (0..take.min(cand.len()))
            .map(|k| cand[(start + k) % cand.len()])
            .collect();

        let (tx, rx) = mpsc::channel::<(Res<Msg>, String, usize)>();
        let mut errs: Vec<String> = Vec::new();
        let mut bad: Option<(Msg, String)> = None;
        // 按"不同上游"去重统计坏 rcode：同一上游在后续波次里重复应答不能算
        // （否则一个快速吐 SERVFAIL 的上游会让另外两个还没回话的上游被误判）
        let mut bad_seen = vec![false; n];
        let mut bad_distinct = 0usize;
        // 只对「已明确回过坏 rcode」的上游停止后续波次重发。
        // Err/超时（如 DoQ 连接丢失、读超时）不在跳过范围内：它们可能是暂时故障或丢包，
        // 保留原设计的 500ms 分片重试以恢复；若把 Err 也永久跳过，会在 DoH 冷却 +
        // DoQ 短暂断连时过早退化/放大单个坏 rcode 响应的权重。
        let mut bad_done = vec![false; n];
        // v1.1.7 单飞：每个上游在本查询内最多只有一份在途请求。收到其结果（Ok/Err）后清除，
        // 该 Err 上游下一波仍可重试；在途期间的新波次不再向它重复派发。
        let mut inflight = vec![false; n];
        // Err 仍按不同上游去重：选中上游全部 Err 且没有任何坏 rcode 时立即返回。
        let mut err_seen = vec![false; n];
        let mut err_distinct = 0usize;
        let mut waves = 0usize;
        let mut next_wave = Instant::now();

        while Instant::now() < deadline {
            // 每 500ms 再派发一轮（对齐 smartdns 的短切片重试）
            if waves < MAX_WAVES && Instant::now() >= next_wave {
                for &i in &picked {
                    // 仅跳过已明确回过坏 rcode 的上游；Err/超时的上游仍可在返回后的下一波重试。
                    if bad_done[i] {
                        info.skipped_bad = info.skipped_bad.saturating_add(1);
                        continue;
                    }
                    // 单飞：该上游对本查询已有一份在途请求（例如首次回复 >500ms），
                    // 不再为同一查询派生重复副本；等它的结果 Ok/Err 回来后再决定是否重试。
                    if inflight[i] {
                        info.skipped_inflight = info.skipped_inflight.saturating_add(1);
                        continue;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    inflight[i] = true;
                    info.dispatches = info.dispatches.saturating_add(1);
                    let slot = self.upstreams[i].clone();
                    let nm = slot.up.name();
                    let q2 = q.clone();
                    let tx2 = tx.clone();
                    std::thread::spawn(move || {
                        let r = slot.up.query(&q2, remaining);
                        // 失败日志放在这里：竞速输掉的结果会被丢弃，
                        // 只有在线程里记才看得到"上游为什么坏"。
                        if let Err(e) = &r {
                            log_upstream_fail(&nm, e);
                        }
                        let _ = tx2.send((r, slot.up.name(), i));
                    });
                }
                waves += 1;
                info.waves = waves.min(255) as u8;
                next_wave = Instant::now() + WAVE_INTERVAL;
            }

            let any_inflight = picked.iter().any(|&i| inflight[i]);
            if waves >= MAX_WAVES && !any_inflight {
                // 所有波次已发完且当前没有任何在途请求，不可能再收到新响应，直接结束避免空等 deadline。
                break;
            }
            let now = Instant::now();
            let until_deadline = deadline.saturating_duration_since(now);
            let wait = if waves >= MAX_WAVES {
                until_deadline
            } else {
                next_wave.saturating_duration_since(now).min(until_deadline)
            };
            if wait.is_zero() {
                continue;
            }

            match rx.recv_timeout(wait) {
                Ok((Ok(m), name, idx)) => {
                    if let Some(flag) = inflight.get_mut(idx) {
                        *flag = false; // 该上游本次尝试已结束（响应）；允许后续按规则重试或标记终态
                    }
                    // 与 mosdns v5.2+ 对齐：只有 NOERROR / NXDOMAIN 立即采用，
                    // 坏 rcode 继续等别的上游；全部都是坏 rcode 时用最后一个兜底。
                    if m.rcode() == RCODE_NOERROR || m.rcode() == RCODE_NXDOMAIN {
                        info.winner = name.clone();
                        if dbg {
                            info.attempts.push(format!(
                                "{} ok rcode={} ans={} @{}ms",
                                name,
                                m.rcode(),
                                m.answer.len(),
                                t0.elapsed().as_millis()
                            ));
                        }
                        return Ok(m);
                    }
                    if crate::log::enabled(crate::log::LV_DEBUG) {
                        let qname = q
                            .question
                            .first()
                            .map(|x| x.name.clone())
                            .unwrap_or_default();
                        crate::log::debug(format!(
                            "upstream {} returned rcode {} for {}, waiting next upstream",
                            name,
                            m.rcode(),
                            crate::log::escape_field(&qname)
                        ));
                    }
                    if dbg {
                        info.attempts.push(format!(
                            "{} bad rcode={} @{}ms",
                            name,
                            m.rcode(),
                            t0.elapsed().as_millis()
                        ));
                    }
                    errs.push(format!("{}: bad rcode {}", name, m.rcode()));
                    if let Some(d) = bad_done.get_mut(idx) {
                        *d = true;
                    }
                    if let Some(flag) = bad_seen.get_mut(idx) {
                        if !*flag {
                            *flag = true;
                            bad_distinct += 1;
                        }
                    }
                    if bad_distinct >= take {
                        // 这一批上游集体给了坏 rcode：直接采用最后一个（与 mosdns 只等
                        // concurrent 个响应的语义一致），别把整条预算耗到 5s
                        if dbg {
                            info.attempts.push(format!(
                                "{} 个不同上游都回了坏 rcode（本次选中 {} 个），提前放弃",
                                bad_distinct, take
                            ));
                        }
                        info.winner = name;
                        return Ok(m);
                    }
                    bad = Some((m, name));
                }
                Ok((Err(e), name, idx)) => {
                    if let Some(flag) = inflight.get_mut(idx) {
                        *flag = false; // Err 也是在途结束：下一波（500ms 定时）仍可重试恢复
                    }
                    if dbg {
                        info.attempts.push(format!(
                            "{} err @{}ms: {}",
                            name,
                            t0.elapsed().as_millis(),
                            e
                        ));
                    }
                    errs.push(format!("{}: {}", name, e));
                    if let Some(f) = err_seen.get_mut(idx) {
                        if !*f {
                            *f = true;
                            err_distinct += 1;
                        }
                    }
                    if err_distinct >= take && bad.is_none() {
                        // 被选中的上游全部 Err 且没有坏 rcode 可兜底：立即返回。
                        // 若同时存在坏 rcode（混合情形），保持原语义：Err 上游仍可重试恢复，
                        // 等到有好结果或总预算结束再用最后的坏响应兜底。
                        if dbg {
                            info.attempts.push(format!(
                                "{} 个不同上游都失败，立即返回（不空等预算）",
                                err_distinct
                            ));
                        }
                        return Err(format!("all upstreams failed: {:?}", errs));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if let Some((m, name)) = bad {
            info.winner = name;
            return Ok(m);
        }
        if errs.is_empty() {
            // 全部上游都在总超时前没回包（解析/握手卡住时常这样），给个可读的原因
            Err(format!(
                "all upstreams failed: no result within {:?}",
                budget
            ))
        } else {
            Err(format!("all upstreams failed: {:?}", errs))
        }
    }
}

impl Exec for Forward {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        // 预算不能超过本次查询的剩余截止时间：一条链里可能有两次 forward
        // （local 被 drop_resp 后再走 remote），各自 5s 会让客户端等到 10s。
        let budget = QUERY_TIMEOUT.min(ctx.deadline.saturating_duration_since(Instant::now()));
        if budget < Duration::from_millis(50) {
            return Err("query deadline exceeded before forward".to_string());
        }
        let q = ctx.q.clone();
        let mut info = ForwardInfo::default();
        let r = self.exchange(&q, budget, &mut info);
        if (info.skipped_inflight > 0 || info.skipped_bad > 0) && log::enabled(log::LV_DEBUG) {
            log::debug(format!(
                "forward dedup: waves={} dispatches={} skipped_inflight={} skipped_bad={} winner={}",
                info.waves,
                info.dispatches,
                info.skipped_inflight,
                info.skipped_bad,
                if info.winner.is_empty() { "-" } else { &info.winner }
            ));
        }
        ctx.tries = ctx.tries.saturating_add(info.waves);
        let winner = info.winner.clone();
        if !info.attempts.is_empty() {
            // 累加：一条链上可能有两次 forward（local → remote），不能被后者覆盖
            ctx.attempts.extend(info.attempts);
        }
        let resp = r?;
        ctx.note_f(|| format!("fwd[{}]", winner));
        ctx.set_resp(resp);
        Ok(())
    }
}

// ==================== ipset exec ====================

pub struct IpSetExec {
    pub set4: Option<String>,
    pub mask4: u8,
    pub set6: Option<String>,
    pub mask6: u8,
}

impl IpSetExec {
    /// QuickSetup format: `set_name,{inet|inet6},mask`
    pub fn parse(args: &str) -> Result<IpSetExec, String> {
        let fs: Vec<&str> = args.split_whitespace().collect();
        if fs.len() > 2 {
            return Err(format!("expect no more than 2 fields, got {}", fs.len()));
        }
        let mut e = IpSetExec {
            set4: None,
            mask4: 24,
            set6: None,
            mask6: 32,
        };
        for a in fs {
            let ss: Vec<&str> = a.split(',').collect();
            if ss.len() != 3 {
                return Err(format!("invalid ipset args [{}]", a));
            }
            let mask: u8 = ss[2].parse().map_err(|_| "invalid mask".to_string())?;
            match ss[1] {
                "inet" => {
                    if mask > 32 {
                        return Err(format!("invalid ipv4 mask {} in [{}]", mask, a));
                    }
                    e.set4 = Some(ss[0].to_string());
                    e.mask4 = if mask == 0 { 24 } else { mask };
                }
                "inet6" => {
                    if mask > 128 {
                        return Err(format!("invalid ipv6 mask {} in [{}]", mask, a));
                    }
                    e.set6 = Some(ss[0].to_string());
                    e.mask6 = if mask == 0 { 32 } else { mask };
                }
                other => return Err(format!("invalid set family [{}]", other)),
            }
        }
        Ok(e)
    }

}

impl Exec for IpSetExec {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        let r = match ctx.r.as_ref() {
            Some(r) => r,
            None => return Ok(()),
        };
        let mut jobs: Vec<(String, IpAddr, u8)> = Vec::new();
        for rr in &r.answer {
            match (&rr.rdata, rr.rtype) {
                (RData::A(ip), _) => {
                    if let Some(set) = &self.set4 {
                        jobs.push((set.clone(), IpAddr::V4(*ip), self.mask4));
                    }
                }
                (RData::Aaaa(ip), _) => {
                    if let Some(set) = &self.set6 {
                        jobs.push((set.clone(), IpAddr::V6(*ip), self.mask6));
                    }
                }
                _ => {}
            }
        }
        if !jobs.is_empty() {
            ctx.note_f(|| format!("ipset({})", jobs.len()));
        }
        for (set, ip, mask) in jobs {
            if let Err(e) = crate::ipset::add(&set, ip, mask) {
                log::warn(format!("ipset add {} {}/{} failed: {}", set, ip, mask, e));
            }
        }
        Ok(())
    }
}

// ==================== ttl ====================

pub struct TtlExec {
    pub fix: u32,
    pub min: u32,
    pub max: u32,
}

impl TtlExec {
    /// QuickSetup format: `{min-max|fix}`
    pub fn parse(s: &str) -> Result<TtlExec, String> {
        let s = s.trim();
        match s.split_once('-') {
            Some((l, u)) => {
                let l: u32 = l.parse().map_err(|_| "invalid lower bound".to_string())?;
                let u: u32 = u.parse().map_err(|_| "invalid upper bound".to_string())?;
                Ok(TtlExec { fix: 0, min: l, max: u })
            }
            None => {
                let f: u32 = s.parse().map_err(|_| "invalid ttl".to_string())?;
                Ok(TtlExec { fix: f, min: 0, max: 0 })
            }
        }
    }
}

impl Exec for TtlExec {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        ctx.note("ttl");
        if let Some(r) = ctx.r.as_mut() {
            if self.fix > 0 {
                r.set_ttl(self.fix);
            } else {
                if self.min > 0 {
                    r.apply_min_ttl(self.min);
                }
                if self.max > 0 {
                    r.apply_max_ttl(self.max);
                }
            }
        }
        Ok(())
    }
}

// ==================== black_hole ====================

pub struct BlackHole {
    v4: Vec<std::net::Ipv4Addr>,
    v6: Vec<std::net::Ipv6Addr>,
}

impl BlackHole {
    pub fn parse(args: &str) -> Result<BlackHole, String> {
        let mut b = BlackHole {
            v4: vec![],
            v6: vec![],
        };
        for s in args.split_whitespace() {
            let a: IpAddr = s.parse().map_err(|_| format!("invalid ip addr [{}]", s))?;
            match a {
                IpAddr::V4(v) => b.v4.push(v),
                IpAddr::V6(v) => b.v6.push(v),
            }
        }
        Ok(b)
    }
}

impl Exec for BlackHole {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        if ctx.q.question.len() != 1 {
            return Ok(());
        }
        let q = &ctx.q.question[0];
        let name = q.name.clone();
        if q.qtype == TYPE_A && !self.v4.is_empty() {
            ctx.note("blackhole");
            let mut r = ctx.q.set_reply(RCODE_NOERROR);
            for ip in &self.v4 {
                r.answer.push(RR {
                    name: name.clone(),
                    rtype: TYPE_A,
                    class: CLASS_IN,
                    ttl: 300,
                    rdata: RData::A(*ip),
                });
            }
            ctx.set_resp(r);
        } else if q.qtype == TYPE_AAAA && !self.v6.is_empty() {
            ctx.note("blackhole");
            let mut r = ctx.q.set_reply(RCODE_NOERROR);
            for ip in &self.v6 {
                r.answer.push(RR {
                    name: name.clone(),
                    rtype: TYPE_AAAA,
                    class: CLASS_IN,
                    ttl: 300,
                    rdata: RData::Aaaa(*ip),
                });
            }
            ctx.set_resp(r);
        }
        Ok(())
    }
}

// ==================== prefer_ipv4 (dual selector) ====================

/// prefer_ipv4：对齐 mosdns v5.3.0 的 dual_selector 缓存
/// key = 归一化 qname，value = (是否应屏蔽 AAAA, 写入时刻)，TTL 1 小时。
const PREFER_CACHE_TTL: Duration = Duration::from_secs(3600);
const PREFER_CACHE_MAX: usize = 8192;

pub struct PreferIpv4 {
    /// `only_ipv4` 模式：AAAA 一律回 NODATA（NOERROR + 空 answer + SOA，smartdns 风格）
    ipv4_only: bool,
    cache: Mutex<HashMap<String, (bool, Instant)>>,
}

impl PreferIpv4 {
    pub fn new(ipv4_only: bool) -> PreferIpv4 {
        PreferIpv4 {
            ipv4_only,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn cache_get(&self, key: &str) -> Option<bool> {
        let g = self.cache.lock().ok()?;
        match g.get(key) {
            Some((v, t)) if t.elapsed() < PREFER_CACHE_TTL => Some(*v),
            _ => None,
        }
    }

    fn cache_put(&self, key: String, block: bool) {
        if let Ok(mut g) = self.cache.lock() {
            if g.len() >= PREFER_CACHE_MAX {
                g.clear();
            }
            g.insert(key, (block, Instant::now()));
        }
    }
}

impl RExec for PreferIpv4 {
    fn exec(&self, ctx: &mut QCtx, next: &Walker) -> Res {
        if ctx.q.question.len() != 1 {
            return next.exec_next(ctx);
        }
        let qtype = ctx.q.question[0].qtype;
        if qtype != TYPE_AAAA {
            return next.exec_next(ctx);
        }

        // only_ipv4 模式：AAAA 直接返回 NODATA，不查上游
        if self.ipv4_only {
            ctx.note("only_ipv4(soa)");
            let r = crate::dns::no_data_reply(&ctx.q);
            ctx.set_resp(r);
            return Ok(());
        }

        // 命中缓存：直接按上次的双栈探测结果处理，不再发参考查询
        let qname = normalize_domain(&ctx.q.question[0].name);
        if let Some(block) = self.cache_get(&qname) {
            if block {
                ctx.note("prefer_v4(block,cached)");
                let r = gen_empty_reply(&ctx.q, RCODE_NOERROR);
                ctx.set_resp(r);
                return Ok(());
            }
            ctx.note("prefer_v4(pass,cached)");
            return next.exec_next(ctx);
        }

        let mut ref_ctx = ctx.copy_ctx();
        ref_ctx.q.question[0].qtype = TYPE_A;
        let org_ctx = ctx.copy_ctx();
        let deadline = ctx.deadline;

        enum PreferEv {
            /// Some(true)=有 A 记录，Some(false)=成功但无 A 记录，None=参考查询出错/超时（不得缓存）
            Ref(Option<bool>),
            Org(Res, Option<Msg>, Option<String>, u8, Vec<String>),
        }

        let (tx, rx) = mpsc::channel::<PreferEv>();
        let tx_ref = tx.clone();
        let tx_org = tx;

        {
            let next = next.clone();
            std::thread::spawn(move || {
                let mut c = ref_ctx;
                let e = next.exec_next(&mut c);
                let has = match (e, c.r.as_ref()) {
                    (Ok(()), Some(m))
                        if m.rcode() == RCODE_NOERROR || m.rcode() == RCODE_NXDOMAIN =>
                    {
                        Some(m.has_rr(TYPE_A))
                    }
                    _ => None,
                };
                let _ = tx_ref.send(PreferEv::Ref(has));
            });
        }
        {
            let next = next.clone();
            std::thread::spawn(move || {
                let mut c = org_ctx;
                let e = next.exec_next(&mut c);
                let _ = tx_org.send(PreferEv::Org(e, c.r, c.trace, c.tries, c.attempts));
            });
        }

        let mut ref_state: Option<Option<bool>> = None;
        let mut org_res: Option<(Res, Option<Msg>, Option<String>, u8, Vec<String>)> = None;
        let mut org_done_at: Option<Instant> = None;

        loop {
            if ref_state == Some(Some(true)) {
                ctx.note("prefer_v4(block)");
                self.cache_put(qname.clone(), true);
                let r = gen_empty_reply(&ctx.q, RCODE_NOERROR);
                ctx.set_resp(r);
                return Ok(());
            }
            if org_res.is_some() {
                match ref_state {
                    Some(Some(false)) => {
                        let (e, r, trace, tries, attempts) = org_res.take().unwrap();
                        apply_branch(ctx, r, trace, tries, attempts);
                        ctx.note("prefer_v4(pass)");
                        self.cache_put(qname.clone(), false);
                        return e;
                    }
                    Some(None) => {
                        // 参考 A 查询失败：放行本次 AAAA，但不写入缓存（避免误放行 1 小时）
                        let (e, r, trace, tries, attempts) = org_res.take().unwrap();
                        apply_branch(ctx, r, trace, tries, attempts);
                        ctx.note("prefer_v4(pass,ref-err)");
                        return e;
                    }
                    None => {
                        let waited = org_done_at.map(|t| t.elapsed()).unwrap_or_default();
                        if waited >= Duration::from_millis(500) || Instant::now() >= deadline {
                            let (e, r, trace, tries, attempts) = org_res.take().unwrap();
                            apply_branch(ctx, r, trace, tries, attempts);
                            if e.is_ok() {
                                ctx.note("prefer_v4(pass,no-ref)");
                            }
                            return e;
                        }
                    }
                    Some(Some(true)) => unreachable!(),
                }
            }
            let now = Instant::now();
            if now >= deadline {
                if let Some((e, r, trace, tries, attempts)) = org_res.take() {
                    apply_branch(ctx, r, trace, tries, attempts);
                    if e.is_ok() {
                        ctx.note("prefer_v4(pass,no-ref)");
                    }
                    return e;
                }
                return Err("prefer_ipv4: deadline exceeded".to_string());
            }
            let mut wait = deadline.saturating_duration_since(now);
            if let Some(t) = org_done_at {
                if ref_state.is_none() {
                    let ref_wait = Duration::from_millis(500).saturating_sub(t.elapsed());
                    wait = wait.min(ref_wait);
                }
            }
            match rx.recv_timeout(wait) {
                Ok(PreferEv::Ref(v)) => ref_state = Some(v),
                Ok(PreferEv::Org(e, r, trace, tries, attempts)) => {
                    org_res = Some((e, r, trace, tries, attempts));
                    org_done_at = Some(Instant::now());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if org_res.is_some() {
                        let (e, r, trace, tries, attempts) = org_res.take().unwrap();
                        apply_branch(ctx, r, trace, tries, attempts);
                        ctx.note("prefer_v4(pass,no-ref)");
                        return e;
                    }
                    return Err("prefer_ipv4: worker disconnected".to_string());
                }
            }
        }
    }
}

fn apply_branch(
    ctx: &mut QCtx,
    r: Option<Msg>,
    trace: Option<String>,
    tries: u8,
    attempts: Vec<String>,
) {
    ctx.r = r;
    ctx.resp_gen += 1;
    if trace.is_some() {
        ctx.trace = trace;
    }
    ctx.tries = tries;
    if !attempts.is_empty() {
        ctx.attempts = attempts;
    }
}

// ==================== fallback ====================

pub struct Fallback {
    pub primary: Arc<dyn Exec>,
    pub secondary: Arc<dyn Exec>,
    pub threshold: Duration,
    pub always_standby: bool,
}

impl Exec for Fallback {
    fn exec(&self, ctx: &mut QCtx) -> Res {
        let p_ctx = ctx.copy_ctx();
        let s_ctx = ctx.copy_ctx();
        let (tx, rx) = mpsc::channel::<Option<(Msg, Option<String>, u8, Vec<String>)>>();

        let (tx_p, tx_s) = (tx.clone(), tx.clone());
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let prim = self.primary.clone();
        let sec = self.secondary.clone();
        let threshold = self.threshold;
        let always = self.always_standby;

        {
            let mut c = p_ctx;
            std::thread::spawn(move || {
                let e = prim.exec(&mut c);
                match (e, c.r) {
                    (Ok(()), Some(r)) => {
                        let _ = done_tx.send(());
                        let _ = tx_p.send(Some((r, c.trace, c.tries, c.attempts)));
                    }
                    _ => {
                        drop(done_tx);
                        let _ = tx_p.send(None);
                    }
                }
            });
        }
        {
            let mut c = s_ctx;
            std::thread::spawn(move || {
                if !always {
                    match done_rx.recv_timeout(threshold) {
                        Ok(()) => return,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => {}
                    }
                }
                let e = sec.exec(&mut c);
                let r = match (e, c.r) {
                    (Ok(()), Some(r)) => Some((r, c.trace, c.tries, c.attempts)),
                    _ => None,
                };
                let _ = tx_s.send(r);
            });
        }
        drop(tx);

        let mut finished = 0usize;
        while finished < 2 {
            let left = ctx.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("fallback: deadline exceeded".to_string());
            }
            match rx.recv_timeout(left) {
                Ok(Some((r, trace, tries, attempts))) => {
                    apply_branch(ctx, Some(r), trace, tries, attempts);
                    ctx.note("fallback(ok)");
                    return Ok(());
                }
                Ok(None) => {
                    finished += 1;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err("fallback: deadline exceeded".to_string());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Err("no valid response from both primary and secondary".to_string())
    }
}

// ==================== matchers ====================

pub struct QNameMatcher {
    pub set: DomainSet,
}

impl Matcher for QNameMatcher {
    fn matches(&self, ctx: &QCtx) -> Res<bool> {
        for q in &ctx.q.question {
            if self.set.matches(&q.name) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub struct QTypeMatcher {
    pub types: HashSet<u16>,
}

impl QTypeMatcher {
    pub fn parse(args: &str) -> Result<QTypeMatcher, String> {
        let mut types = HashSet::new();
        for (i, s) in args.split_whitespace().enumerate() {
            let n: u16 = s
                .parse()
                .map_err(|_| format!("arg #{} is not an int", i))?;
            types.insert(n);
        }
        Ok(QTypeMatcher { types })
    }
}

impl Matcher for QTypeMatcher {
    fn matches(&self, ctx: &QCtx) -> Res<bool> {
        for q in &ctx.q.question {
            if self.types.contains(&q.qtype) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub struct ClientIpMatcher {
    pub set: Arc<IpSet>,
}

impl Matcher for ClientIpMatcher {
    fn matches(&self, ctx: &QCtx) -> Res<bool> {
        match ctx.client {
            Some(ip) => Ok(self.set.contains(ip)),
            None => Ok(false),
        }
    }
}

pub struct RespIpMatcher {
    pub set: Arc<IpSet>,
}

impl Matcher for RespIpMatcher {
    fn matches(&self, ctx: &QCtx) -> Res<bool> {
        let r = match ctx.r.as_ref() {
            Some(r) => r,
            None => return Ok(false),
        };
        for rr in &r.answer {
            match rr.rdata {
                RData::A(ip) => {
                    if self.set.contains(IpAddr::V4(ip)) {
                        return Ok(true);
                    }
                }
                RData::Aaaa(ip) => {
                    if self.set.contains(IpAddr::V6(ip)) {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        Ok(false)
    }
}

pub fn log_query_err(tag: &str, e: &str) {
    log::warn(format!("[{}] {}", tag, e));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    /// 测试用最小 TCP DNS 服务器：按 rcode 回复，可配置每条响应的延迟。
    struct FakeDnsServer {
        addr: SocketAddr,
        requests: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        accept_thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FakeDnsServer {
        fn start(rcode: u16, delay: Duration) -> FakeDnsServer {
            Self::start_mode(rcode, delay, false)
        }

        /// 第一次收到的请求不回包直接断开（模拟 DoQ/TCP 短暂 Err），之后的请求正常回 NOERROR。
        fn start_flaky_first() -> FakeDnsServer {
            Self::start_mode(RCODE_NOERROR, Duration::ZERO, true)
        }

        fn start_mode(rcode: u16, delay: Duration, flaky_first: bool) -> FakeDnsServer {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let reqs = requests.clone();
            let st = stop.clone();
            let accept_thread = std::thread::spawn(move || {
                while !st.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let reqs = reqs.clone();
                            let st = st.clone();
                            std::thread::spawn(move || {
                                Self::handle(stream, rcode, delay, flaky_first, reqs, st)
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            FakeDnsServer {
                addr,
                requests,
                stop,
                accept_thread: Some(accept_thread),
            }
        }

        fn handle(
            mut stream: TcpStream,
            rcode: u16,
            delay: Duration,
            flaky_first: bool,
            requests: Arc<AtomicUsize>,
            stop: Arc<AtomicBool>,
        ) {
            stream
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut len_buf = [0u8; 2];
            loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match stream.read_exact(&mut len_buf) {
                    Ok(()) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue
                    }
                    Err(_) => break,
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut buf = vec![0u8; len];
                if stream.read_exact(&mut buf).is_err() {
                    break;
                }
                let req = match Msg::parse(&buf) {
                    Ok(q) => q,
                    Err(_) => break,
                };
                let ordinal = requests.fetch_add(1, Ordering::SeqCst);
                if flaky_first && ordinal == 0 {
                    // 不回包直接关闭：客户端读到 EOF，本次上游尝试返回 Err。
                    break;
                }
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                let resp = req.set_reply(rcode);
                let bytes = resp.pack();
                if stream
                    .write_all(&(bytes.len() as u16).to_be_bytes())
                    .is_err()
                {
                    break;
                }
                if stream.write_all(&bytes).is_err() {
                    break;
                }
                let _ = stream.flush();
            }
        }
    }

    impl Drop for FakeDnsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
        }
    }

    fn tcp_slot(addr: SocketAddr) -> UpstreamSlot {
        UpstreamSlot {
            up: Upstream::Tcp {
                addr,
                idle: Duration::from_secs(10),
                pool: Arc::new(Mutex::new(Vec::new())),
            },
        }
    }

    /// 回归：A 立即回 SERVFAIL 后，后续 500ms 波次不得再向 A 重发；只重发仍未响应的 B。
    #[test]
    fn bad_rcode_upstream_not_reissued_in_later_waves() {
        let fast = FakeDnsServer::start(RCODE_SERVFAIL, Duration::ZERO);
        let slow = FakeDnsServer::start(RCODE_SERVFAIL, Duration::from_millis(700));
        let fwd = Forward {
            upstreams: vec![tcp_slot(fast.addr), tcp_slot(slow.addr)],
            concurrent: 2,
        };
        let mut q = Msg::new();
        q.id = 0x1234;
        q.flags = FLAG_RD;
        q.question.push(Question {
            name: "example.test.".to_string(),
            raw_labels: Vec::new(),
            qtype: TYPE_A,
            qclass: CLASS_IN,
        });
        let mut info = ForwardInfo::default();
        let t0 = Instant::now();
        let r = fwd.exchange(&q, Duration::from_secs(3), &mut info);
        assert!(r.is_ok(), "unexpected error: {:?}", r.err());
        assert_eq!(r.unwrap().rcode(), RCODE_SERVFAIL);
        assert_eq!(
            fast.requests.load(Ordering::SeqCst),
            1,
            "fast upstream already answered bad rcode; it must not get a second request"
        );
        // v1.1.7 单飞：慢上游在700ms才回第一份，500ms波次不得再向仍在途的它派副本。
        assert_eq!(
            slow.requests.load(Ordering::SeqCst),
            1,
            "slow upstream had a request in flight; it must not receive an in-flight duplicate"
        );
        assert_eq!(info.dispatches, 2, "one dispatch per upstream is enough");
        assert_eq!(info.skipped_inflight, 1, "500ms wave skipped the still-inflight slow upstream");
        assert_eq!(info.skipped_bad, 1, "500ms wave skipped the upstream that answered bad rcode");
        let bad_attempts = info
            .attempts
            .iter()
            .filter(|a| a.contains("bad rcode="))
            .count();
        assert_eq!(bad_attempts, 2, "exactly one terminal answer from each upstream");
        assert!(
            t0.elapsed() < Duration::from_millis(1400),
            "all-bad-rcode fast fail should return as soon as both distinct upstreams answered"
        );
    }

    /// 回归（canary 压测发现）：Err 不是坏 rcode，不能被加入「不再重发」名单。
    /// A 首次请求被断开(Err)，B 慢回 SERVFAIL；500ms 波次必须重试 A 并拿到 NOERROR，
    /// 而不是把 A 当终态、最终退回 B 的 SERVFAIL。
    #[test]
    fn error_upstream_is_retried_and_can_recover_in_later_wave() {
        let flaky = FakeDnsServer::start_flaky_first();
        let slow_bad = FakeDnsServer::start(RCODE_SERVFAIL, Duration::from_millis(700));
        let fwd = Forward {
            upstreams: vec![tcp_slot(flaky.addr), tcp_slot(slow_bad.addr)],
            concurrent: 2,
        };
        let mut q = Msg::new();
        q.id = 0x5678;
        q.flags = FLAG_RD;
        q.question.push(Question {
            name: "example.test.".to_string(),
            raw_labels: Vec::new(),
            qtype: TYPE_A,
            qclass: CLASS_IN,
        });
        let mut info = ForwardInfo::default();
        let t0 = Instant::now();
        let r = fwd.exchange(&q, Duration::from_millis(1300), &mut info);
        assert!(r.is_ok(), "unexpected error: {:?}", r.err());
        assert_eq!(
            r.unwrap().rcode(),
            RCODE_NOERROR,
            "retry of the transiently failed upstream should recover a good answer"
        );
        assert_eq!(
            flaky.requests.load(Ordering::SeqCst),
            2,
            "the Err upstream must be retried in the next 500ms wave (once failed, once recovered)"
        );
        // 另一上游仍在途，单飞保证它不被重复派发；Err 上游则按原语义获准重试。
        assert_eq!(
            slow_bad.requests.load(Ordering::SeqCst),
            1,
            "slow upstream was still in flight at the 500ms wave; no duplicate may be sent"
        );
        assert_eq!(info.dispatches, 3, "wave1 A+B, wave2 retries only recovered Err upstream A");
        assert_eq!(info.skipped_inflight, 1, "slow upstream skipped once while in flight");
        assert!(
            t0.elapsed() < Duration::from_millis(1200),
            "recovery should arrive on the 500ms wave, before the 1300ms budget ends"
        );
    }

    #[test]
    fn msg_key_is_case_insensitive_and_uses_raw_labels() {
        let mk = |name: &str, raw_labels: Vec<Vec<u8>>| {
            let mut m = Msg::new();
            m.question.push(Question {
                name: name.to_string(),
                raw_labels,
                qtype: TYPE_A,
                qclass: CLASS_IN,
            });
            msg_key(&m).unwrap()
        };
        assert_eq!(mk("Example.COM.", Vec::new()), mk("example.com.", Vec::new()));
        assert_eq!(
            mk(
                "Example.COM.",
                vec![b"Example".to_vec(), b"COM".to_vec()]
            ),
            mk(
                "example.com.",
                vec![b"example".to_vec(), b"com".to_vec()]
            )
        );
        // Two distinct non-UTF-8 wire labels that both display as U+FFFD must not collide
        assert_ne!(
            mk("\u{fffd}.test.", vec![vec![0xfe], b"test".to_vec()]),
            mk("\u{fffd}.test.", vec![vec![0xff], b"test".to_vec()])
        );
    }

    #[test]
    fn forward_exits_early_when_waves_exhausted_and_nothing_inflight() {
        let bad_srv = FakeDnsServer::start(RCODE_SERVFAIL, Duration::ZERO);
        // Bind and drop to obtain a closed local port that refuses immediately.
        let closed_addr = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let fwd = Forward {
            upstreams: vec![tcp_slot(bad_srv.addr), tcp_slot(closed_addr)],
            concurrent: 2,
        };
        let mut q = Msg::new();
        q.id = 0x9999;
        q.flags = FLAG_RD;
        q.question.push(Question {
            name: "example.test.".to_string(),
            raw_labels: Vec::new(),
            qtype: TYPE_A,
            qclass: CLASS_IN,
        });
        let mut info = ForwardInfo::default();
        let t0 = Instant::now();
        let r = fwd.exchange(&q, Duration::from_secs(5), &mut info);
        assert_eq!(r.unwrap().rcode(), RCODE_SERVFAIL);
        assert!(
            t0.elapsed() < Duration::from_millis(3000),
            "should exit right after MAX_WAVES when nothing is in flight, took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn msg_key_distinguishes_qclass() {
        let mk = |qc: u16| {
            let mut m = Msg::new();
            m.question.push(Question {
                name: "version.bind.".to_string(),
                raw_labels: Vec::new(),
                qtype: 16,
                qclass: qc,
            });
            msg_key(&m).unwrap()
        };
        assert_ne!(mk(1), mk(3));
    }

    #[test]
    fn ipset_exec_rejects_out_of_range_masks() {
        assert!(IpSetExec::parse("gfwlist,inet,24").is_ok());
        assert!(IpSetExec::parse("gfwlist6,inet6,64").is_ok());
        assert!(IpSetExec::parse("gfwlist,inet,33").is_err());
        assert!(IpSetExec::parse("gfwlist6,inet6,129").is_err());
    }

    struct FailExec;
    impl Exec for FailExec {
        fn exec(&self, _ctx: &mut QCtx) -> Res {
            Err("boom".to_string())
        }
    }

    #[test]
    fn redirect_restores_original_question_on_error() {
        let mut map = RedirectMap::default();
        map.add_rule("orig.test target.test").unwrap();
        let redir = Redirect { map };
        let mut q = Msg::new();
        q.id = 7;
        q.question.push(Question {
            name: "orig.test.".to_string(),
            raw_labels: vec![b"orig".to_vec(), b"test".to_vec()],
            qtype: TYPE_A,
            qclass: CLASS_IN,
        });
        let mut ctx = QCtx::new(q, None);
        let chain = Arc::new(vec![ChainNode {
            matches: vec![],
            exec: ExecKind::Plain(Arc::new(FailExec)),
        }]);
        let res = redir.exec(&mut ctx, &Walker::start(chain));
        assert!(res.is_err());
        assert_eq!(ctx.q.question[0].name, "orig.test.");
        assert_eq!(
            ctx.q.question[0].raw_labels,
            vec![b"orig".to_vec(), b"test".to_vec()]
        );
    }

    struct RefServfailThenOrgOk;
    impl Exec for RefServfailThenOrgOk {
        fn exec(&self, ctx: &mut QCtx) -> Res {
            if ctx.q.question[0].qtype == TYPE_A {
                ctx.set_resp(ctx.q.set_reply(RCODE_SERVFAIL));
            } else {
                ctx.set_resp(ctx.q.set_reply(RCODE_NOERROR));
            }
            Ok(())
        }
    }

    #[test]
    fn prefer_ipv4_does_not_cache_servfail_ref_response() {
        let p = PreferIpv4::new(false);
        let mut q = Msg::new();
        q.id = 1;
        q.question.push(Question {
            name: "flaky.test.".to_string(),
            raw_labels: Vec::new(),
            qtype: TYPE_AAAA,
            qclass: CLASS_IN,
        });
        let mut ctx = QCtx::new(q, None);
        let chain = Arc::new(vec![ChainNode {
            matches: vec![],
            exec: ExecKind::Plain(Arc::new(RefServfailThenOrgOk)),
        }]);
        p.exec(&mut ctx, &Walker::start(chain)).unwrap();
        assert!(p.cache_get("flaky.test").is_none());
        assert!(ctx
            .trace
            .as_deref()
            .unwrap_or("")
            .contains("prefer_v4(pass,ref-err)"));
    }

    struct SlowRefOrgOk;
    impl Exec for SlowRefOrgOk {
        fn exec(&self, ctx: &mut QCtx) -> Res {
            if ctx.q.question[0].qtype == TYPE_A {
                std::thread::sleep(Duration::from_millis(400));
                ctx.set_resp(ctx.q.set_reply(RCODE_NOERROR));
            } else {
                let mut r = ctx.q.set_reply(RCODE_NOERROR);
                r.answer.push(RR {
                    name: "slowref.test.".to_string(),
                    rtype: TYPE_AAAA,
                    class: CLASS_IN,
                    ttl: 60,
                    rdata: RData::Aaaa("2001:db8::1".parse().unwrap()),
                });
                ctx.set_resp(r);
            }
            Ok(())
        }
    }

    #[test]
    fn prefer_ipv4_preserves_org_response_at_deadline() {
        let p = PreferIpv4::new(false);
        let mut q = Msg::new();
        q.id = 2;
        q.question.push(Question {
            name: "slowref.test.".to_string(),
            raw_labels: Vec::new(),
            qtype: TYPE_AAAA,
            qclass: CLASS_IN,
        });
        let mut ctx = QCtx::new(q, None);
        ctx.deadline = Instant::now() + Duration::from_millis(120);
        let chain = Arc::new(vec![ChainNode {
            matches: vec![],
            exec: ExecKind::Plain(Arc::new(SlowRefOrgOk)),
        }]);
        let res = p.exec(&mut ctx, &Walker::start(chain));
        assert!(res.is_ok(), "must preserve org AAAA response: {:?}", res);
        assert_eq!(ctx.r.as_ref().unwrap().answer.len(), 1);
    }
}
