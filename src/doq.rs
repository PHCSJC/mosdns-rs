//! DNS-over-QUIC 上游（RFC 9250）。
//!
//! 用 quinn + rustls。对外是阻塞接口：调用方（forward 的工作线程）直接 `query()`，
//! 内部用 tokio runtime 驱动异步 IO。
//!
//! 要点：
//! - 报文必须把 DNS Message ID 置 0（RFC 9250 §4.2），响应回来后恢复成客户端原始 ID；
//! - 每个查询一条双向流，报文用 2 字节长度前缀分帧（与 TCP 相同）；
//! - 连接复用：一条 QUIC 连接可承载多路流；连接挂了下次查询自动重连；
//! - SNI/证书校验名默认取 addr 里的主机名，可用 `server_name` 覆盖（addr 写 IP 时很有用）。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::dns::Msg;
use crate::log;
use crate::resolve;

const DOQ_ALPN: &[u8] = b"doq";

pub struct DoqUpstream {
    pub host: String,
    pub port: u16,
    pub server_name: String,
    client_cfg: quinn::ClientConfig,
    endpoint_v4: Mutex<Option<quinn::Endpoint>>,
    endpoint_v6: Mutex<Option<quinn::Endpoint>>,
    rt: tokio::runtime::Runtime,
    conn: Mutex<Option<(u64, quinn::Connection)>>,
    next_conn_id: AtomicU64,
    picker: resolve::AddrPicker,
}

impl DoqUpstream {
    pub fn new(
        host: &str,
        port: u16,
        server_name: Option<&str>,
        insecure: bool,
        idle: Duration,
        bootstrap: Option<&str>,
    ) -> Result<Arc<DoqUpstream>, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .thread_name("doq")
            .build()
            .map_err(|e| format!("doq runtime: {}", e))?;

        let sn = server_name
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string());

        let tls_arc = crate::dot::build_client_config(Some(DOQ_ALPN), insecure)?;
        let tls = (*tls_arc).clone();
        // 会话恢复：rustls 的 ClientConfig 默认就是 Resumption::in_memory_sessions(256)，
        // 即重连时用 PSK 恢复握手（省掉证书验证）。这里保持默认，不额外配置。
        // 0-RTT 未启用（需要 enable_early_data = true + quinn 的 into_0rtt()）。

        let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| format!("doq quic config: {}", e))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(qcc));
        // QUIC 连接的空闲超时（默认 30s，对齐 mosdns 的 idle_timeout 语义）
        let mut tc = quinn::TransportConfig::default();
        if let Ok(v) = quinn::IdleTimeout::try_from(idle) {
            tc.max_idle_timeout(Some(v));
        }
        client_cfg.transport_config(Arc::new(tc));

        Ok(Arc::new(DoqUpstream {
            host: host.to_string(),
            port,
            server_name: sn,
            client_cfg,
            endpoint_v4: Mutex::new(None),
            endpoint_v6: Mutex::new(None),
            rt,
            conn: Mutex::new(None),
            next_conn_id: AtomicU64::new(0),
            picker: resolve::AddrPicker::new(host, port, bootstrap),
        }))
    }

    fn endpoint_for(&self, sa: SocketAddr) -> Result<quinn::Endpoint, String> {
        let (slot, bind) = if sa.is_ipv4() {
            (&self.endpoint_v4, "0.0.0.0:0")
        } else {
            (&self.endpoint_v6, "[::]:0")
        };
        let mut g = slot
            .lock()
            .map_err(|_| "doq endpoint lock poisoned".to_string())?;
        if let Some(ep) = g.as_ref() {
            return Ok(ep.clone());
        }
        let _guard = self.rt.enter();
        let mut endpoint = quinn::Endpoint::client(bind.parse().unwrap())
            .map_err(|e| format!("doq endpoint {}: {}", bind, e))?;
        endpoint.set_default_client_config(self.client_cfg.clone());
        drop(_guard);
        *g = Some(endpoint.clone());
        Ok(endpoint)
    }

    pub fn addr_desc(&self) -> String {
        format!("quic://{}:{}", self.host, self.port)
    }

    fn invalidate_conn(&self, failed_id: u64) {
        if let Ok(mut g) = self.conn.lock() {
            if g.as_ref().map(|(id, _)| *id == failed_id).unwrap_or(false) {
                *g = None;
            }
        }
    }

    async fn connection(&self, deadline: Instant) -> Result<(u64, quinn::Connection), String> {
        if let Ok(g) = self.conn.lock() {
            if let Some((id, c)) = g.as_ref() {
                if c.close_reason().is_none() {
                    return Ok((*id, c.clone()));
                }
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("doq timeout".to_string());
        }
        let cands = self.picker.candidates(left)?;
        let total = cands.len();
        let mut last_err = String::from("doq: no address");
        for (k, (idx, sa)) in cands.iter().enumerate() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // 剩余预算里给每个候选分一份：最多 3s，且不超过剩余时间
            let per = (left / (total - k) as u32)
                .clamp(Duration::from_secs(1), Duration::from_secs(3))
                .min(left);
            let endpoint = self.endpoint_for(*sa)?;
            match endpoint.connect(*sa, &self.server_name) {
                Ok(connecting) => match tokio::time::timeout(per, connecting).await {
                    Ok(Ok(conn)) => {
                        self.picker.mark_good(*idx);
                        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Ok(mut g) = self.conn.lock() {
                            *g = Some((id, conn.clone()));
                        }
                        return Ok((id, conn));
                    }
                    Ok(Err(e)) => {
                        last_err = format!("doq handshake {} ({}): {}", sa, self.server_name, e)
                    }
                    Err(_) => {
                        last_err =
                            format!("doq handshake timeout {} ({})", sa, self.server_name)
                    }
                },
                Err(e) => last_err = format!("doq connect {}: {}", sa, e),
            }
            self.picker.mark_bad(*idx);
            if crate::log::enabled(crate::log::LV_DEBUG) {
                log::debug(format!(
                    "doq {} 失败，换下一个地址（{}/{}）",
                    sa,
                    k + 1,
                    total
                ));
            }
        }
        // 全挂了：清缓存，下次重新解析拿新顺序
        self.picker.invalidate();
        Err(last_err)
    }

    pub fn query(&self, q: &Msg, timeout: Duration) -> Result<Msg, String> {
        let mut q2 = q.clone();
        q2.id = 0; // RFC 9250: DoQ 查询的 ID 必须为 0
        let bytes = q2.pack();
        if bytes.len() > 65533 {
            return Err("doq query too large".to_string());
        }
        let deadline = Instant::now() + timeout;
        let rem = || deadline.saturating_duration_since(Instant::now());
        let resp = self.rt.block_on(async {
            let (conn_id, conn) = self.connection(deadline).await?;
            let res: Result<Vec<u8>, String> = async {
                let left = rem();
                if left.is_zero() {
                    return Err("doq open_bi timeout".to_string());
                }
                let (mut send, mut recv) = tokio::time::timeout(left, conn.open_bi())
                    .await
                    .map_err(|_| "doq open_bi timeout".to_string())?
                    .map_err(|e| format!("doq open_bi: {}", e))?;
                let mut framed = Vec::with_capacity(bytes.len() + 2);
                framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                framed.extend_from_slice(&bytes);
                let left = rem();
                if left.is_zero() {
                    return Err("doq write timeout".to_string());
                }
                tokio::time::timeout(left, send.write_all(&framed))
                    .await
                    .map_err(|_| "doq write timeout".to_string())?
                    .map_err(|e| format!("doq write: {}", e))?;
                let _ = send.finish();
                let left = rem();
                if left.is_zero() {
                    return Err("doq read timeout".to_string());
                }
                // RFC 9250: 2 字节长度前缀 + 最大 65535 字节 DNS 报文 = 65537 字节
                let body = tokio::time::timeout(left, recv.read_to_end(65537))
                    .await
                    .map_err(|_| "doq read timeout".to_string())?
                    .map_err(|e| format!("doq read: {}", e))?;
                Ok(body)
            }
            .await;
            // 单流读超时不拆掉健康的多路复用 QUIC 连接（慢/坏域名不应连累其它并发查询）。
            if let Err(ref e) = res {
                if e != "doq read timeout" {
                    self.invalidate_conn(conn_id);
                }
            }
            res
        })?;

        if resp.len() < 14 {
            return Err(format!("doq response too short: {} bytes", resp.len()));
        }
        let len = u16::from_be_bytes([resp[0], resp[1]]) as usize;
        if len + 2 > resp.len() {
            return Err(format!(
                "doq response truncated: want {} have {}",
                len,
                resp.len() - 2
            ));
        }
        let mut m = Msg::parse(&resp[2..2 + len])?;
        m.id = q.id;
        Ok(m)
    }
}
