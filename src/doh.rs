//! DoH（DNS over HTTPS，RFC 8484）上游：POST `application/dns-message`，走 HTTP/2。
//!
//! 与原版 mosdns 的 https:// 对齐：默认端口 443、路径来自 URL、HTTP/2 多路复用、
//! 连接复用（一条 h2 连接承载多路请求）。
//!
//! v1.1.4 起对上游限流/网关错误做显式降载：
//! - HTTP 429/5xx 等完整收到的应用层错误**不再清空共享 h2 连接**（那不是连接坏了）；
//! - 429 尊重 `Retry-After`（缺省 1s），5xx 从 500ms、其它 4xx 从 2s 起指数退避并封顶；
//! - 冷却期内直接快速失败，让同一查询的其它上游先答，不向坏掉的服务继续加压；
//! - 每个 DoH 上游最多 8 个在途请求，超出的转发线程有界等待（计入本查询超时预算）；
//! - 只有传输/协议层错误才丢弃「出错的那条」连接缓存，且不会误清别的线程刚建好的新连接。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request};
use rustls::pki_types::ServerName;

use crate::dns::Msg;
use crate::dot::tls_config_h2;
use crate::log;
use crate::resolve;

/// 默认每 DoH 上游最多 4 个在途请求（v1.1.6 为固定 8；实测 doh.pub 晚高峰仍频繁限流）。
/// 可在配置的单个 upstream 下用 `max_inflight: N`（1..=64）覆盖。
pub const DOH_MAX_INFLIGHT: usize = 4;
pub const DOH_MAX_INFLIGHT_LIMIT: usize = 64;
const COOLDOWN_429_DEFAULT_SECS: u64 = 1;
const COOLDOWN_429_MAX_SECS: u64 = 30;
const COOLDOWN_5XX_BASE_MS: u64 = 500;
const COOLDOWN_5XX_MAX_SECS: u64 = 5;
const COOLDOWN_OTHER_BASE_SECS: u64 = 2;
const COOLDOWN_OTHER_MAX_SECS: u64 = 30;
const MAX_BACKOFF_SHIFT: u32 = 5;
/// 退避等级清零的“健康观察期”：最后一次应用层失败之后必须持续这么久没有新失败，
/// 成功响应才能把 level 清零。避免间歇限流时一两个成功就把 429 永远困在 level 1。
const HEALTHY_RESET_AFTER_SECS: u64 = 10;
const MAX_DNS_MSG_SIZE: usize = 65535;

pub struct DohUpstream {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
    bootstrap: Option<String>,
    tls: Arc<rustls::ClientConfig>,
    idle: Duration,
    rt: tokio::runtime::Runtime,
    /// 当前缓存的唯一一条 h2 连接。id 用来保证失效只作用于真正出错的那条连接。
    client: Mutex<Option<ClientConn>>,
    next_conn_id: AtomicU64,
    picker: resolve::AddrPicker,
    /// (上次出 5xx 的地址下标, 连续次数)：同一地址连续 2 次 5xx 就换下一个地址
    five_xx: Mutex<(usize, u32)>,
    /// 应用层错误（429/5xx/其它非 200）后的短期指数退避。
    backoff: Mutex<BackoffState>,
    /// 在途 DoH 请求数上限（包括等待网络响应的时间）。
    inflight: Mutex<usize>,
    inflight_cv: Condvar,
    max_inflight: usize,
    /// 轻量累计计数器：在每次新退避轮次的 DEBUG 行里输出，便于观察真实错误/冷却跳过/成功数。
    stat_ok: AtomicU64,
    stat_http_429: AtomicU64,
    stat_http_5xx: AtomicU64,
    stat_http_other: AtomicU64,
    stat_transport_err: AtomicU64,
    stat_cooldown_skips: AtomicU64,
    stat_episodes: AtomicU64,
}

struct ClientConn {
    id: u64,
    addr: SocketAddr,
    send: SendRequest<Bytes>,
    last: Instant,
}

#[derive(Default)]
struct BackoffState {
    /// 连续失败「轮次」；初始0，首次失败升到1。只有在冷却结束且最后一次应用层失败之后
    /// 已过去 `HEALTHY_RESET_AFTER_SECS` 秒、期间不再有失败时，成功才把等级清零。
    level: u32,
    until: Option<Instant>,
    reason: String,
    /// 最近一次应用层失败（429/5xx/其它非200）时刻，用于健康观察期判断。
    last_failure: Option<Instant>,
}

/// exchange 的错误分成两类：HTTP 状态码是完整响应，连接仍然健康；其它才是传输层问题。
/// 单条流超时也未必表示底层 h2 连接损坏（例如单域名上游递归慢），不拆共享连接。
struct DohFailure {
    msg: String,
    http_status: Option<u16>,
    retry_after: Option<Duration>,
    invalidate_conn: bool,
}

impl DohFailure {
    fn other(msg: String) -> DohFailure {
        DohFailure {
            msg,
            http_status: None,
            retry_after: None,
            invalidate_conn: true,
        }
    }

    fn stream_timeout(msg: String) -> DohFailure {
        DohFailure {
            msg,
            http_status: None,
            retry_after: None,
            invalidate_conn: false,
        }
    }
}

/// 等待在途名额的 RAII 许可；无论成功、失败还是提前返回都会归还名额并唤醒一个等待者。
struct DohPermit<'a> {
    owner: &'a DohUpstream,
}

impl Drop for DohPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.owner.inflight.lock() {
            *g = g.saturating_sub(1);
            self.owner.inflight_cv.notify_one();
        }
    }
}

/// RFC 7231 Retry-After 的 delta-seconds 形式（doh.pub 实际返回整数秒）；HTTP-date 形式忽略。
fn parse_retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let s = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    s.parse::<u64>()
        .ok()
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
}

/// level：连续失败轮次，从 1 开始。退避随连续失败轮次翻倍，成功即清零。
fn cooldown_delay(status: u16, retry_after: Option<Duration>, level: u32) -> Duration {
    let shift = level.saturating_sub(1).min(MAX_BACKOFF_SHIFT);
    let factor = 1u32 << shift;
    if status == 429 {
        retry_after
            .unwrap_or(Duration::from_secs(COOLDOWN_429_DEFAULT_SECS).saturating_mul(factor))
            .min(Duration::from_secs(COOLDOWN_429_MAX_SECS))
    } else if (500..600).contains(&status) {
        Duration::from_millis(COOLDOWN_5XX_BASE_MS)
            .saturating_mul(factor)
            .min(Duration::from_secs(COOLDOWN_5XX_MAX_SECS))
    } else {
        Duration::from_secs(COOLDOWN_OTHER_BASE_SECS)
            .saturating_mul(factor)
            .min(Duration::from_secs(COOLDOWN_OTHER_MAX_SECS))
    }
}

impl DohUpstream {
    pub fn new(
        host: &str,
        port: u16,
        path: &str,
        bootstrap: Option<&str>,
        insecure: bool,
        idle: Duration,
        max_inflight: usize,
    ) -> Result<Arc<DohUpstream>, String> {
        let max_inflight = max_inflight.clamp(1, DOH_MAX_INFLIGHT_LIMIT);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .thread_name("doh")
            .build()
            .map_err(|e| format!("doh runtime: {}", e))?;
        let authority = if port == 443 {
            host.to_string()
        } else {
            format!("{}:{}", host, port)
        };
        let path = if path.is_empty() { "/dns-query" } else { path };
        let tls = if insecure {
            crate::dot::build_client_config(Some(b"h2"), true)?
        } else {
            tls_config_h2()
        };
        Ok(Arc::new(DohUpstream {
            host: host.to_string(),
            port,
            authority,
            path: path.to_string(),
            bootstrap: bootstrap.map(|s| s.to_string()),
            tls,
            idle,
            rt,
            client: Mutex::new(None),
            next_conn_id: AtomicU64::new(0),
            picker: resolve::AddrPicker::new(host, port, bootstrap),
            five_xx: Mutex::new((usize::MAX, 0)),
            backoff: Mutex::new(BackoffState::default()),
            inflight: Mutex::new(0),
            inflight_cv: Condvar::new(),
            max_inflight,
            stat_ok: AtomicU64::new(0),
            stat_http_429: AtomicU64::new(0),
            stat_http_5xx: AtomicU64::new(0),
            stat_http_other: AtomicU64::new(0),
            stat_transport_err: AtomicU64::new(0),
            stat_cooldown_skips: AtomicU64::new(0),
            stat_episodes: AtomicU64::new(0),
        }))
    }

    /// 累计计数摘要（输出在新退避轮次的 DEBUG 行末尾，便于估算实际限流强度与降载命中数）。
    fn stats_desc(&self) -> String {
        format!(
            "ok={} http429={} http5xx={} httpOther={} transportErr={} cooldownSkips={} episodes={}",
            self.stat_ok.load(Ordering::Relaxed),
            self.stat_http_429.load(Ordering::Relaxed),
            self.stat_http_5xx.load(Ordering::Relaxed),
            self.stat_http_other.load(Ordering::Relaxed),
            self.stat_transport_err.load(Ordering::Relaxed),
            self.stat_cooldown_skips.load(Ordering::Relaxed),
            self.stat_episodes.load(Ordering::Relaxed),
        )
    }

    pub fn addr_desc(&self) -> String {
        format!("https://{}{}", self.authority, self.path)
    }

    /// 本次要试的地址候选（多地址故障切换，见 resolve::AddrPicker）
    fn candidates(&self, timeout: Duration) -> Result<Vec<(usize, SocketAddr)>, String> {
        self.picker.candidates(timeout)
    }

    /// 冷却期内快速失败；只有真正拿到并发许可后才向网络发请求。
    fn cooldown_error(&self) -> Option<String> {
        let now = Instant::now();
        let b = match self.backoff.lock() {
            Ok(g) => g,
            Err(_) => return Some("doh backoff state poisoned".to_string()),
        };
        if let Some(until) = b.until {
            if until > now {
                self.stat_cooldown_skips.fetch_add(1, Ordering::Relaxed);
                let left_ms = until.duration_since(now).as_millis();
                return Some(format!(
                    "doh backing off ({}ms left, last: {}; level {})",
                    left_ms, b.reason, b.level
                ));
            }
        }
        None
    }

    fn acquire_permit(&self, deadline: Instant) -> Result<DohPermit<'_>, String> {
        let mut g = self
            .inflight
            .lock()
            .map_err(|_| "doh inflight lock poisoned".to_string())?;
        loop {
            if *g < self.max_inflight {
                *g += 1;
                return Ok(DohPermit { owner: self });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "doh concurrency limit reached (max {}, wait timeout)",
                    self.max_inflight
                ));
            }
            let wait = deadline.saturating_duration_since(now);
            let (ng, _) = self
                .inflight_cv
                .wait_timeout(g, wait)
                .map_err(|_| "doh inflight condvar poisoned".to_string())?;
            g = ng;
        }
    }

    /// 记录一次应用层失败。若已在冷却中（并发请求先后返回同一波错误），只延长到至少相同
    /// 退避时长，不重复升级 level；返回 (level, 本次冷却时长, 是否是新失败轮次)。
    fn note_app_failure(
        &self,
        status: u16,
        retry_after: Option<Duration>,
        detail: &str,
    ) -> (u32, Duration, bool) {
        let now = Instant::now();
        let mut b = match self.backoff.lock() {
            Ok(g) => g,
            Err(_) => return (0, Duration::ZERO, false),
        };
        let active = b.until.map(|u| u > now).unwrap_or(false);
        if !active {
            b.level = b.level.saturating_add(1).min(8);
        }
        b.last_failure = Some(now);
        let delay = cooldown_delay(status, retry_after, b.level);
        let new_until = now + delay;
        if b.until.map(|u| u < new_until).unwrap_or(true) {
            b.until = Some(new_until);
        }
        b.reason = detail.to_string();
        (b.level, delay, !active)
    }

    /// 收到完整 HTTP 200 即证明服务可用：清零连续 5xx 计数。
    /// v1.1.7：退避等级清零更保守——必须同时满足
    /// ① 当前没有生效中的冷却（并发在途成功不能撤销刚触发的退避）；
    /// ② 距最后一次应用层失败已超过 `HEALTHY_RESET_AFTER_SECS` 秒的健康观察期。
    /// 这样间歇性429不会因一两个成功响应让 level 永远停在1，失败会真正升级为指数退避。
    fn note_success(&self) {
        self.stat_ok.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        if let Ok(mut b) = self.backoff.lock() {
            let cooling = b.until.map(|u| u > now).unwrap_or(false);
            let healthy_long_enough = b
                .last_failure
                .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(HEALTHY_RESET_AFTER_SECS))
                .unwrap_or(true);
            if !cooling && healthy_long_enough {
                b.level = 0;
                b.until = None;
                b.reason.clear();
            }
        }
        if let Ok(mut g) = self.five_xx.lock() {
            *g = (usize::MAX, 0);
        }
    }

    async fn connect(&self, sa: SocketAddr, timeout: Duration) -> Result<SendRequest<Bytes>, String> {
        let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(sa))
            .await
            .map_err(|_| format!("doh tcp connect timeout {}", sa))?
            .map_err(|e| format!("doh tcp connect {}: {}", sa, e))?;
        tcp.set_nodelay(true).ok();

        let name = ServerName::try_from(self.host.clone())
            .map_err(|e| format!("doh server name {}: {}", self.host, e))?;
        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        let tls = tokio::time::timeout(timeout, connector.connect(name, tcp))
            .await
            .map_err(|_| format!("doh tls timeout {}", self.host))?
            .map_err(|e| format!("doh tls {}: {}", self.host, e))?;

        let (send_req, conn) = tokio::time::timeout(timeout, h2::client::handshake(tls))
            .await
            .map_err(|_| "doh h2 handshake timeout".to_string())?
            .map_err(|e| format!("doh h2 handshake: {}", e))?;
        // 连接驱动放在 runtime 上跑
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(send_req)
    }

    /// 取一条到指定地址的连接：只复用「同地址、未空闲超时」的那条；每次复用都续 last。
    /// 返回 (SendRequest, 连接 id)。连接 id 用于传输层错误时精确失效，不误伤新连接。
    fn send_req(&self, sa: SocketAddr, timeout: Duration) -> Result<(SendRequest<Bytes>, u64), String> {
        {
            let mut g = match self.client.lock() {
                Ok(g) => g,
                Err(_) => return Err("doh client cache poisoned".to_string()),
            };
            if let Some(c) = g.as_mut() {
                if c.addr == sa && c.last.elapsed() < self.idle {
                    c.last = Instant::now();
                    return Ok((c.send.clone(), c.id));
                }
                // 地址不同或空闲超时：只换掉缓存，不影响已经拿到 clones 的在途流。
                *g = None;
            }
        }
        let c = self.rt.block_on(self.connect(sa, timeout))?;
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut g = match self.client.lock() {
                Ok(g) => g,
                Err(_) => return Err("doh client cache poisoned".to_string()),
            };
            *g = Some(ClientConn {
                id,
                addr: sa,
                send: c.clone(),
                last: Instant::now(),
            });
        }
        Ok((c, id))
    }

    /// 仅当缓存里仍是那条出错的连接时才丢弃；别的线程刚建好的新连接不受影响。
    fn invalidate_client(&self, failed_id: u64) {
        if let Ok(mut g) = self.client.lock() {
            if g.as_ref().map(|c| c.id == failed_id).unwrap_or(false) {
                *g = None;
            }
        }
    }

    pub fn query(&self, q: &Msg, timeout: Duration) -> Result<Msg, String> {
        let deadline = Instant::now() + timeout;
        if let Some(e) = self.cooldown_error() {
            return Err(e);
        }
        // 并发上限：拿不到名额时最多等到本查询的 deadline，不无限排队。
        let _permit = self.acquire_permit(deadline)?;
        // 等名额期间可能有别的并发请求刚刚触发冷却，拿到许可后再看一次。
        if let Some(e) = self.cooldown_error() {
            return Err(e);
        }

        let bytes = q.pack();
        // 传输层错误最多尝试 2 次（两次共享总超时）；应用层 HTTP 错误不在这里重试。
        for attempt in 0..2 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("doh timeout".to_string());
            }
            // 逐个地址试（每个查询最多换 2 个地址，避免把预算耗光）
            let cands = self.candidates(left)?;
            let mut chosen: Option<(usize, SocketAddr, SendRequest<Bytes>, u64)> = None;
            let mut last_err = String::from("doh: no address");
            for (k, (idx, sa)) in cands.iter().enumerate() {
                if k >= 2 {
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match self.send_req(*sa, left) {
                    Ok((c, conn_id)) => {
                        self.picker.mark_good(*idx);
                        chosen = Some((*idx, *sa, c, conn_id));
                        break;
                    }
                    Err(e) => {
                        self.stat_transport_err.fetch_add(1, Ordering::Relaxed);
                        self.picker.mark_bad(*idx);
                        last_err = e;
                        if log::enabled(log::LV_DEBUG) {
                            log::debug(format!("doh {} 失败，换下一个地址", sa));
                        }
                    }
                }
            }
            let (idx, sa, send_req, conn_id) = match chosen {
                Some(x) => x,
                None => {
                    self.picker.invalidate();
                    if attempt == 1 {
                        return Err(last_err);
                    }
                    continue;
                }
            };
            match self.rt.block_on(self.exchange(send_req, bytes.clone(), deadline)) {
                Ok(resp) => {
                    let mut m = match Msg::parse(&resp) {
                        Ok(m) => m,
                        Err(e) => {
                            // 响应体损坏不算健康成功：按传输/协议层错误失效本连接并重试一次。
                            self.stat_transport_err.fetch_add(1, Ordering::Relaxed);
                            self.invalidate_client(conn_id);
                            let msg = format!("doh parse: {}", e);
                            if attempt == 1 {
                                return Err(msg);
                            }
                            if log::enabled(log::LV_DEBUG) {
                                log::debug(format!("doh retry after error: {}", msg));
                            }
                            continue;
                        }
                    };
                    self.note_success();
                    m.id = q.id;
                    return Ok(m);
                }
                Err(e) => {
                    if let Some(status) = e.http_status {
                        // ★ 应用层响应（429/5xx 等）：h2 连接是好的，绝不清 client 缓存。
                        //   返回 Err 让 forward 其它上游立即胜出；本 upstream 进入短期退避。
                        let is_5xx = (500..600).contains(&status);
                        if is_5xx {
                            let mut g = match self.five_xx.lock() {
                                Ok(g) => g,
                                Err(_) => return Err(e.msg),
                            };
                            if g.0 == idx {
                                g.1 = g.1.saturating_add(1);
                            } else {
                                g.0 = idx;
                                g.1 = 1;
                            }
                            if g.1 >= 2 && cands.len() > 1 {
                                let switched = self.picker.mark_bad(idx);
                                g.1 = 0;
                                // 只有在选择器确实切换了当前地址时才记“换地址”。
                                // 并发在途的后续5xx可能继续命中旧地址，但此时 cur 已不是它，不再重复刷日志。
                                if switched && log::enabled(log::LV_DEBUG) {
                                    log::debug(format!(
                                        "doh {} 连续 2 次 5xx，已切换下一个地址",
                                        sa
                                    ));
                                }
                            }
                        }
                        let ret = if is_5xx {
                            format!("{} ({})", e.msg, sa)
                        } else {
                            e.msg.clone()
                        };
                        if status == 429 {
                            self.stat_http_429.fetch_add(1, Ordering::Relaxed);
                        } else if is_5xx {
                            self.stat_http_5xx.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.stat_http_other.fetch_add(1, Ordering::Relaxed);
                        }
                        let detail = format!("{} on {}", e.msg, sa);
                        let (level, delay, new_episode) =
                            self.note_app_failure(status, e.retry_after, &detail);
                        if new_episode {
                            self.stat_episodes.fetch_add(1, Ordering::Relaxed);
                        }
                        if new_episode && log::enabled(log::LV_DEBUG) {
                            log::debug(format!(
                                "doh backoff {}ms (level {}) after {} on {}; {}",
                                delay.as_millis(),
                                level,
                                e.msg,
                                sa,
                                self.stats_desc()
                            ));
                        }
                        // 不在本查询内立即重试同一限流服务，避免把 429/502 放大成重试风暴。
                        return Err(ret);
                    }

                    // 传输/协议错误：仅当判定连接可能损坏时才失效该条连接；单流超时不拆共享 h2。
                    self.stat_transport_err.fetch_add(1, Ordering::Relaxed);
                    let msg = e.msg;
                    if e.invalidate_conn {
                        self.invalidate_client(conn_id);
                    }
                    if attempt == 1 {
                        return Err(msg);
                    }
                    if log::enabled(log::LV_DEBUG) {
                        log::debug(format!("doh retry after error: {}", msg));
                    }
                }
            }
        }
        Err("doh exchange failed".to_string())
    }

    async fn exchange(
        &self,
        send_req: SendRequest<Bytes>,
        body: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, DohFailure> {
        let uri = format!("https://{}{}", self.authority, self.path);
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", body.len().to_string())
            .body(())
            .map_err(|e| DohFailure::other(format!("doh build request: {}", e)))?;

        let rem = || deadline.saturating_duration_since(Instant::now());
        let left = rem();
        if left.is_zero() {
            return Err(DohFailure::other("doh timeout".to_string()));
        }
        let mut sender = tokio::time::timeout(left, send_req.ready())
            .await
            .map_err(|_| DohFailure::other("doh ready timeout".to_string()))?
            .map_err(|e| DohFailure::other(format!("doh connection not ready: {}", e)))?;

        let (resp, mut send_body) = sender
            .send_request(req, false)
            .map_err(|e| DohFailure::other(format!("doh send request: {}", e)))?;
        send_body
            .send_data(Bytes::from(body), true)
            .map_err(|e| DohFailure::other(format!("doh send body: {}", e)))?;

        let left = rem();
        if left.is_zero() {
            return Err(DohFailure::stream_timeout("doh response timeout".to_string()));
        }
        let resp = tokio::time::timeout(left, resp)
            .await
            .map_err(|_| DohFailure::stream_timeout("doh response timeout".to_string()))?
            .map_err(|e| DohFailure::other(format!("doh response: {}", e)))?;
        let status = resp.status();
        if status != http::StatusCode::OK {
            // 保留 header（Retry-After）后直接返回。不读错误 body 也没关系：drop RecvStream
            // 只会取消这一条 stream，h2 连接仍可继续多路复用。
            let retry_after = parse_retry_after(resp.headers());
            return Err(DohFailure {
                msg: format!("doh http status {}", status),
                http_status: Some(status.as_u16()),
                retry_after,
                invalidate_conn: false,
            });
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        loop {
            let left = rem();
            if left.is_zero() {
                return Err(DohFailure::stream_timeout("doh body timeout".to_string()));
            }
            match tokio::time::timeout(left, body.data()).await {
                Ok(Some(Ok(chunk))) => {
                    if out.len().saturating_add(chunk.len()) > MAX_DNS_MSG_SIZE {
                        return Err(DohFailure::other("doh response too large".to_string()));
                    }
                    out.extend_from_slice(&chunk);
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                Ok(Some(Err(e))) => return Err(DohFailure::other(format!("doh body: {}", e))),
                Ok(None) => break,
                Err(_) => return Err(DohFailure::stream_timeout("doh body timeout".to_string())),
            }
        }
        if out.is_empty() {
            return Err(DohFailure::other("doh empty body".to_string()));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_integer_seconds_is_parsed() {
        let mut h = http::HeaderMap::new();
        h.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("2"));
        assert_eq!(parse_retry_after(&h), Some(Duration::from_secs(2)));
        h.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("bad"));
        assert_eq!(parse_retry_after(&h), None);
        h.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("0"));
        assert_eq!(parse_retry_after(&h), None);
    }

    fn test_upstream(max_inflight: usize) -> Arc<DohUpstream> {
        DohUpstream::new(
            "127.0.0.1",
            443,
            "/dns-query",
            None,
            true,
            Duration::from_secs(30),
            max_inflight,
        )
        .unwrap()
    }

    #[test]
    fn backoff_keeps_cooldown_survives_expiry_then_escalates_and_resets_after_healthy_window() {
        let u = test_upstream(DOH_MAX_INFLIGHT);
        assert_eq!(u.max_inflight, 4, "v1.1.7 default in-flight cap is 4");
        let (level, delay, new_episode) = u.note_app_failure(429, None, "test 429");
        assert_eq!(level, 1);
        assert_eq!(delay, Duration::from_secs(1));
        assert!(new_episode);
        // 并发在途的另一条流成功返回 200：不能把正在生效的冷却清掉。
        u.note_success();
        {
            let b = u.backoff.lock().unwrap();
            assert_eq!(b.level, 1);
            assert!(b.until.unwrap() > Instant::now());
        }
        // 冷却时间已过，但距最后一次失败还不足健康观察期：单个成功不能清零 level，
        // 否则间歇性429会永远停在 level1（v1.1.6 隔夜日志158次429全为level1）。
        {
            let mut b = u.backoff.lock().unwrap();
            b.until = Some(Instant::now() - Duration::from_millis(1));
        }
        u.note_success();
        {
            let b = u.backoff.lock().unwrap();
            assert_eq!(b.level, 1, "single success inside healthy window must not reset level");
        }
        // 再次429：不在冷却中，等级应真正升到2，冷却变2秒。
        let (level, delay, new_episode) = u.note_app_failure(429, None, "test second 429");
        assert_eq!(level, 2);
        assert_eq!(delay, Duration::from_secs(2));
        assert!(new_episode);
        // 模拟冷却已过且距最后一次失败超过健康观察期：成功才清零。
        {
            let now = Instant::now();
            let mut b = u.backoff.lock().unwrap();
            b.until = Some(now - Duration::from_millis(1));
            b.last_failure = Some(now - Duration::from_secs(HEALTHY_RESET_AFTER_SECS) - Duration::from_millis(1));
        }
        u.note_success();
        {
            let b = u.backoff.lock().unwrap();
            assert_eq!(b.level, 0);
            assert!(b.until.is_none());
        }
        assert!(u.stat_ok.load(Ordering::Relaxed) >= 3);
        assert_eq!(u.stat_http_429.load(Ordering::Relaxed), 0, "note_app_failure itself does not bump query counters; query() does");
    }

    #[test]
    fn cooldown_is_exponential_and_capped() {
        assert_eq!(cooldown_delay(429, None, 1), Duration::from_secs(1));
        assert_eq!(cooldown_delay(429, None, 2), Duration::from_secs(2));
        assert_eq!(cooldown_delay(429, None, 5), Duration::from_secs(16));
        assert_eq!(cooldown_delay(429, None, 8), Duration::from_secs(30));
        assert_eq!(
            cooldown_delay(429, Some(Duration::from_secs(3)), 1),
            Duration::from_secs(3)
        );
        assert_eq!(
            cooldown_delay(429, Some(Duration::from_secs(999)), 1),
            Duration::from_secs(30)
        );
        assert_eq!(cooldown_delay(502, None, 1), Duration::from_millis(500));
        assert_eq!(cooldown_delay(502, None, 2), Duration::from_secs(1));
        assert_eq!(cooldown_delay(503, None, 8), Duration::from_secs(5));
        assert_eq!(cooldown_delay(400, None, 1), Duration::from_secs(2));
        assert_eq!(cooldown_delay(404, None, 8), Duration::from_secs(30));
    }
}
