//! DoH3（DNS over HTTPS over HTTP/3）上游。
//!
//! 与官方语义一致：`https://... + enable_http3: true` 或 `h3://...`，
//! 用 QUIC（ALPN "h3"）跑 HTTP/3，然后 POST `application/dns-message`。
//! QUIC 连接复用；连接失效自动重连一次。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::{Method, Request};

use crate::dns::Msg;
use crate::log;
use crate::resolve;

const H3_ALPN: &[u8] = b"h3";
const DOH3_MAX_INFLIGHT: usize = 4;
const MAX_DNS_MSG_SIZE: usize = 65535;
const COOLDOWN_429_DEFAULT_SECS: u64 = 1;
const COOLDOWN_429_MAX_SECS: u64 = 30;
const COOLDOWN_5XX_BASE_MS: u64 = 500;
const COOLDOWN_5XX_MAX_SECS: u64 = 5;
const COOLDOWN_OTHER_BASE_SECS: u64 = 2;
const COOLDOWN_OTHER_MAX_SECS: u64 = 30;
const MAX_BACKOFF_SHIFT: u32 = 5;
const HEALTHY_RESET_AFTER_SECS: u64 = 10;

type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct ClientConn {
    id: u64,
    addr: SocketAddr,
    send: H3SendRequest,
    last: Instant,
}

#[derive(Default)]
struct BackoffState {
    level: u32,
    until: Option<Instant>,
    reason: String,
    last_failure: Option<Instant>,
}

struct H3Failure {
    msg: String,
    http_status: Option<u16>,
    retry_after: Option<Duration>,
    invalidate_conn: bool,
}

impl H3Failure {
    fn other(msg: String) -> H3Failure {
        H3Failure {
            msg,
            http_status: None,
            retry_after: None,
            invalidate_conn: true,
        }
    }

    fn stream_timeout(msg: String) -> H3Failure {
        H3Failure {
            msg,
            http_status: None,
            retry_after: None,
            invalidate_conn: false,
        }
    }
}

struct H3Permit<'a> {
    owner: &'a DohH3Upstream,
}

impl Drop for H3Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.owner.inflight.lock() {
            *g = g.saturating_sub(1);
            self.owner.inflight_cv.notify_one();
        }
    }
}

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

pub struct DohH3Upstream {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
    bootstrap: Option<String>,
    idle: Duration,
    rt: tokio::runtime::Runtime,
    client_cfg: quinn::ClientConfig,
    endpoint_v4: Mutex<Option<quinn::Endpoint>>,
    endpoint_v6: Mutex<Option<quinn::Endpoint>>,
    client: Mutex<Option<ClientConn>>,
    next_conn_id: AtomicU64,
    picker: resolve::AddrPicker,
    backoff: Mutex<BackoffState>,
    five_xx: Mutex<(usize, u32)>,
    inflight: Mutex<usize>,
    inflight_cv: Condvar,
    max_inflight: usize,
}

impl DohH3Upstream {
    pub fn new(
        host: &str,
        port: u16,
        path: &str,
        bootstrap: Option<&str>,
        insecure: bool,
        idle: Duration,
    ) -> Result<Arc<DohH3Upstream>, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .thread_name("doh3")
            .build()
            .map_err(|e| format!("doh3 runtime: {}", e))?;

        // QUIC 客户端：ALPN 必须是 h3
        let tls_arc = crate::dot::build_client_config(Some(H3_ALPN), insecure)?;
        let tls = (*tls_arc).clone();
        let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| format!("doh3 quic config: {}", e))?;
        let client_cfg = quinn::ClientConfig::new(Arc::new(qcc));

        let authority = if port == 443 {
            host.to_string()
        } else {
            format!("{}:{}", host, port)
        };
        let path = if path.is_empty() { "/dns-query" } else { path };

        Ok(Arc::new(DohH3Upstream {
            host: host.to_string(),
            port,
            authority,
            path: path.to_string(),
            bootstrap: bootstrap.map(|s| s.to_string()),
            idle,
            rt,
            client_cfg,
            endpoint_v4: Mutex::new(None),
            endpoint_v6: Mutex::new(None),
            client: Mutex::new(None),
            next_conn_id: AtomicU64::new(0),
            picker: resolve::AddrPicker::new(host, port, bootstrap),
            backoff: Mutex::new(BackoffState::default()),
            five_xx: Mutex::new((usize::MAX, 0)),
            inflight: Mutex::new(0),
            inflight_cv: Condvar::new(),
            max_inflight: DOH3_MAX_INFLIGHT,
        }))
    }

    fn acquire_permit(&self, deadline: Instant) -> Result<H3Permit<'_>, String> {
        let mut g = self
            .inflight
            .lock()
            .map_err(|_| "doh3 inflight lock poisoned".to_string())?;
        loop {
            if *g < self.max_inflight {
                *g += 1;
                return Ok(H3Permit { owner: self });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "doh3 concurrency limit reached (max {}, wait timeout)",
                    self.max_inflight
                ));
            }
            let wait = deadline.saturating_duration_since(now);
            let (ng, _) = self
                .inflight_cv
                .wait_timeout(g, wait)
                .map_err(|_| "doh3 inflight condvar poisoned".to_string())?;
            g = ng;
        }
    }

    fn endpoint_for(&self, sa: SocketAddr) -> Result<quinn::Endpoint, String> {
        let (slot, bind) = if sa.is_ipv4() {
            (&self.endpoint_v4, "0.0.0.0:0")
        } else {
            (&self.endpoint_v6, "[::]:0")
        };
        let mut g = slot
            .lock()
            .map_err(|_| "doh3 endpoint lock poisoned".to_string())?;
        if let Some(ep) = g.as_ref() {
            return Ok(ep.clone());
        }
        let _guard = self.rt.enter();
        let mut endpoint = quinn::Endpoint::client(bind.parse().unwrap())
            .map_err(|e| format!("doh3 endpoint {}: {}", bind, e))?;
        endpoint.set_default_client_config(self.client_cfg.clone());
        drop(_guard);
        *g = Some(endpoint.clone());
        Ok(endpoint)
    }

    pub fn addr_desc(&self) -> String {
        format!("h3://{}{}", self.authority, self.path)
    }

    fn candidates(&self, timeout: Duration) -> Result<Vec<(usize, SocketAddr)>, String> {
        self.picker.candidates(timeout)
    }

    fn cooldown_error(&self) -> Option<String> {
        let now = Instant::now();
        let b = match self.backoff.lock() {
            Ok(g) => g,
            Err(_) => return Some("doh3 backoff state poisoned".to_string()),
        };
        if let Some(until) = b.until {
            if until > now {
                let left_ms = until.duration_since(now).as_millis();
                return Some(format!(
                    "doh3 backing off ({}ms left, last: {}; level {})",
                    left_ms, b.reason, b.level
                ));
            }
        }
        None
    }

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

    fn note_success(&self) {
        let now = Instant::now();
        if let Ok(mut b) = self.backoff.lock() {
            let cooling = b.until.map(|u| u > now).unwrap_or(false);
            let healthy_long_enough = b
                .last_failure
                .map(|t| {
                    now.saturating_duration_since(t)
                        >= Duration::from_secs(HEALTHY_RESET_AFTER_SECS)
                })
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

    async fn connect(&self, sa: SocketAddr, deadline: Instant) -> Result<H3SendRequest, String> {
        let endpoint = self.endpoint_for(sa)?;
        let connecting = endpoint
            .connect(sa, &self.host)
            .map_err(|e| format!("doh3 connect {}: {}", sa, e))?;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("doh3 handshake timeout {}", sa));
        }
        let conn = tokio::time::timeout(left, connecting)
            .await
            .map_err(|_| format!("doh3 handshake timeout {}", sa))?
            .map_err(|e| format!("doh3 handshake {}: {}", sa, e))?;
        let quinn_conn = h3_quinn::Connection::new(conn);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("doh3 h3 init timeout".to_string());
        }
        let (mut driver, send_req) = tokio::time::timeout(left, h3::client::new(quinn_conn))
            .await
            .map_err(|_| "doh3 h3 init timeout".to_string())?
            .map_err(|e| format!("doh3 h3 init: {}", e))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(send_req)
    }

    fn send_req(&self, sa: SocketAddr, deadline: Instant) -> Result<(H3SendRequest, u64), String> {
        {
            let mut g = self
                .client
                .lock()
                .map_err(|_| "doh3 client cache poisoned".to_string())?;
            if let Some(c) = g.as_mut() {
                if c.addr == sa && c.last.elapsed() < self.idle {
                    c.last = Instant::now();
                    return Ok((c.send.clone(), c.id));
                }
                *g = None;
            }
        }
        let c = self.rt.block_on(self.connect(sa, deadline))?;
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut g = self
                .client
                .lock()
                .map_err(|_| "doh3 client cache poisoned".to_string())?;
            *g = Some(ClientConn {
                id,
                addr: sa,
                send: c.clone(),
                last: Instant::now(),
            });
        }
        Ok((c, id))
    }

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
        let _permit = self.acquire_permit(deadline)?;
        if let Some(e) = self.cooldown_error() {
            return Err(e);
        }
        let bytes = q.pack();
        for attempt in 0..2 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("doh3 timeout".to_string());
            }
            let cands = self.candidates(left)?;
            let mut chosen: Option<(usize, SocketAddr, H3SendRequest, u64)> = None;
            let mut last_err = String::from("doh3: no address");
            for (k, (idx, sa)) in cands.iter().enumerate() {
                if k >= 2 {
                    break;
                }
                if deadline.saturating_duration_since(Instant::now()).is_zero() {
                    break;
                }
                match self.send_req(*sa, deadline) {
                    Ok((c, conn_id)) => {
                        self.picker.mark_good(*idx);
                        chosen = Some((*idx, *sa, c, conn_id));
                        break;
                    }
                    Err(e) => {
                        self.picker.mark_bad(*idx);
                        last_err = e;
                        if log::enabled(log::LV_DEBUG) {
                            log::debug(format!("doh3 {} 失败，换下一个地址", sa));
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
                            self.invalidate_client(conn_id);
                            let msg = format!("doh3 parse: {}", e);
                            if attempt == 1 {
                                return Err(msg);
                            }
                            if log::enabled(log::LV_DEBUG) {
                                log::debug(format!("doh3 retry after error: {}", msg));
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
                        let is_5xx = (500..600).contains(&status);
                        if is_5xx {
                            if let Ok(mut g) = self.five_xx.lock() {
                                if g.0 == idx {
                                    g.1 = g.1.saturating_add(1);
                                } else {
                                    g.0 = idx;
                                    g.1 = 1;
                                }
                                if g.1 >= 2 && cands.len() > 1 {
                                    let switched = self.picker.mark_bad(idx);
                                    g.1 = 0;
                                    if switched && log::enabled(log::LV_DEBUG) {
                                        log::debug(format!(
                                            "doh3 {} 连续 2 次 5xx，已切换下一个地址",
                                            sa
                                        ));
                                    }
                                }
                            }
                        }
                        let detail = format!("{} on {}", e.msg, sa);
                        let (level, delay, new_episode) =
                            self.note_app_failure(status, e.retry_after, &detail);
                        if new_episode && log::enabled(log::LV_DEBUG) {
                            log::debug(format!(
                                "doh3 backoff {}ms (level {}) after {} on {}",
                                delay.as_millis(),
                                level,
                                e.msg,
                                sa
                            ));
                        }
                        return Err(if is_5xx {
                            format!("{} ({})", e.msg, sa)
                        } else {
                            e.msg
                        });
                    }
                    if e.invalidate_conn {
                        self.invalidate_client(conn_id);
                    }
                    if attempt == 1 {
                        return Err(e.msg);
                    }
                    if log::enabled(log::LV_DEBUG) {
                        log::debug(format!("doh3 retry after error: {}", e.msg));
                    }
                }
            }
        }
        Err("doh3 exchange failed".to_string())
    }

    async fn exchange(
        &self,
        mut send_req: H3SendRequest,
        body: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, H3Failure> {
        let uri = format!("https://{}{}", self.authority, self.path);
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())
            .map_err(|e| H3Failure::other(format!("doh3 build request: {}", e)))?;

        let rem = || deadline.saturating_duration_since(Instant::now());
        let left = rem();
        if left.is_zero() {
            return Err(H3Failure::other("doh3 timeout".to_string()));
        }
        let mut stream = tokio::time::timeout(left, send_req.send_request(req))
            .await
            .map_err(|_| H3Failure::other("doh3 send_request timeout".to_string()))?
            .map_err(|e| H3Failure::other(format!("doh3 send_request: {}", e)))?;

        let left = rem();
        if left.is_zero() {
            return Err(H3Failure::other("doh3 send_data timeout".to_string()));
        }
        tokio::time::timeout(left, stream.send_data(Bytes::from(body)))
            .await
            .map_err(|_| H3Failure::other("doh3 send_data timeout".to_string()))?
            .map_err(|e| H3Failure::other(format!("doh3 send_data: {}", e)))?;

        let left = rem();
        if left.is_zero() {
            return Err(H3Failure::other("doh3 finish timeout".to_string()));
        }
        tokio::time::timeout(left, stream.finish())
            .await
            .map_err(|_| H3Failure::other("doh3 finish timeout".to_string()))?
            .map_err(|e| H3Failure::other(format!("doh3 finish: {}", e)))?;

        let left = rem();
        if left.is_zero() {
            return Err(H3Failure::stream_timeout("doh3 response timeout".to_string()));
        }
        let resp = tokio::time::timeout(left, stream.recv_response())
            .await
            .map_err(|_| H3Failure::stream_timeout("doh3 response timeout".to_string()))?
            .map_err(|e| H3Failure::other(format!("doh3 response: {}", e)))?;
        let status = resp.status();
        if status != http::StatusCode::OK {
            let retry_after = parse_retry_after(resp.headers());
            return Err(H3Failure {
                msg: format!("doh3 http status {}", status),
                http_status: Some(status.as_u16()),
                retry_after,
                invalidate_conn: false,
            });
        }
        let mut out = Vec::new();
        loop {
            let left = rem();
            if left.is_zero() {
                return Err(H3Failure::stream_timeout("doh3 body timeout".to_string()));
            }
            match tokio::time::timeout(left, stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let seg = chunk.chunk();
                        if out.len().saturating_add(seg.len()) > MAX_DNS_MSG_SIZE {
                            return Err(H3Failure::other("doh3 response too large".to_string()));
                        }
                        out.extend_from_slice(seg);
                        let n = seg.len();
                        chunk.advance(n);
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(H3Failure::other(format!("doh3 body: {}", e))),
                Err(_) => return Err(H3Failure::stream_timeout("doh3 body timeout".to_string())),
            }
        }
        if out.is_empty() {
            return Err(H3Failure::other("doh3 empty body".to_string()));
        }
        Ok(out)
    }
}
