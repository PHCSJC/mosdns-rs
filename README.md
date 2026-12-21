# mosdns-rs

**mosdns v5 的 Rust 重写实现** —— 单二进制、无运行时依赖的 DNS 转发 / 分流器。
配置与插件语义沿用 [mosdns](https://github.com/IrineSistiana/mosdns) v5，行为对齐到上游 **v5.3.4**
（含 v5.2/v5.3 期间修正的 forward 语义、坏 rcode 重试、DoH3 等）。

```
config.yaml (mosdns v5 格式) ──► mosdns-rs ──► udp / tcp / tls / https / h3 / quic 上游
                                    │
                                    └─► cache / hosts / redirect / ipset(netlink) / 分流策略
```

## 特性

- **单文件可执行**：x86-64 约 4.6 MB，aarch64 约 3.9 MB，无 Go 运行时、无 cgo
- **六种上游协议**：`udp` `tcp` `tls`(DoT) `https`(DoH/HTTP2) `h3`(DoH3) `quic`(DoQ)
- **每查询一行决策日志**：`path=cache_hit>fwd[quic://…]>goto:tag>ttl>ipset(2)`，排障不用猜
- **ipset 走 netlink**：直接构造 `NFNL_SUBSYS_IPSET` 消息，不 fork 外部命令（实测约 190 倍差距）
- **多地址故障切换**：上游域名有多条 A 记录时逐个尝试，某个地址连不上/反复 5xx 就自动换下一个
- **失败快速返回**：上游明确回了坏 rcode（如 SERVFAIL/REFUSED）后，本轮查询的后续重发波次不再向它重发；同批上游都回坏 rcode 或全部 Err（无坏 rcode 可兜底）时立即返回。Err/超时仍会按 500ms 波次重试以恢复
- **DoH 限流降载（v1.1.4）**：HTTP 429/5xx 是应用层响应，不清共享 h2 连接；429 按 `Retry-After`、5xx 指数退避；单上游最多 8 个在途 DoH 请求
- **有界 lazy 刷新池（v1.1.4）**：8 个固定后台线程 + 1024 容量队列，不再每次过期命中新建线程
- **日志字段转义（v1.1.4）**：qname 中的空格/控制字符/非 ASCII 字节输出为 `\DDD`，每条查询日志始终是单行 ASCII key=value
- **forward 单飞（v1.1.7）**：同一查询对同一上游最多一份在途请求；首次回复>500ms的慢上游不再被后续波次重复派发；Err 返回后仍可在下一波重试，坏 rcode 仍不再重发
- **DoH 进一步降载（v1.1.7）**：默认每上游在途上限 8→4，可用 `max_inflight` 配置；成功需连续健康10秒才清零退避等级；新退避日志附带累计计数
- **轻量观测（v1.1.7）**：`forward dedup:` 记录被抑制的在途重复；lazy 队列满首次/每100次丢弃打点；DoH 累计 ok/429/5xx/other/transportErr/cooldownSkips/episodes
- **faildump独立周期清理（v1.1.8）**：后台维护线程`failclean`每60秒按`fail_keep_days`/`fail_max_mb`清理，即使数天没有任何新失败样本也会在到期后≤60秒删除过期文件；不再只靠`dump()`写入触发
- **配置自检**：`--check` 只构建插件链不监听端口，适合在重启前验证改动
- **低占用**：稳态 2000 qps 约 0.5 核 / 8–10 MB RSS

## 支持的上游

| 形式 | 协议 | 默认端口 | 说明 |
|---|---|---|---|
| `udp://1.1.1.1` | DNS over UDP | 53 | 同 ID 重发，死端口毫秒级判死 |
| `tcp://1.1.1.1` | DNS over TCP | 53 | 2 字节长度分帧，连接池复用 |
| `tls://dns.example.com` | DoT (RFC 7858) | 853 | 证书校验 + 会话恢复 |
| `https://dns.example.com/dns-query` | DoH (RFC 8484) | 443 | HTTP/2 多路复用 |
| `h3://dns.example.com/dns-query` | DoH3 | 443 | HTTP/3 over QUIC，等价 `https://` + `enable_http3: true` |
| `quic://dns.example.com:853` | DoQ (RFC 9250) | 853 | 单流单查询，连接复用 |

每个上游可用的选项：

| 选项 | 说明 |
|---|---|
| `bootstrap` | 解析上游主机名用的 DNS（形如 `223.5.5.5[:53]`），避免自举依赖 |
| `server_name` | `addr` 写 IP 时指定 TLS SNI |
| `enable_http3` | DoH 走 HTTP/3 |
| `insecure_skip_verify` | 跳过证书/主机名校验（自签证书场景，会打 WARN） |
| `idle_timeout` | 长连接空闲上限（秒）。TCP/DoT 默认 10s，DoH/DoH3/DoQ 默认 30s |
| `max_inflight` | v1.1.7：DoH 每上游在途请求上限，范围1..=64；缺省4。只对 `https://`/`h2://` 生效 |

## 快速开始

```sh
# 需要 zig + cargo-zigbuild（用于把 glibc 依赖压到 2.17）
cargo install cargo-zigbuild
# zig: https://ziglang.org/download/ 或 pip install ziglang

# 指定链接目标 glibc 版本，产物可运行于 Debian 9+ / CentOS 7+ / Ubuntu 16.04+
export RUSTFLAGS="-C link-arg=-Wl,--build-id=sha1"
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.17
```

依赖：Rust 1.75+；发布产物要求 **glibc ≥ 2.17**，内核 ≥ 3.2。

> 为什么不用 `cargo build`：默认会用构建机的 glibc（如 Debian 12 = 2.36）链接，
> 产物会要求 `GLIBC_2.34`，在 Debian 11 及更老的系统上直接起不来。
> `cargo zigbuild --target …gnu.2.17` 只改变链接时使用的 glibc 桩，代码生成不变，性能一致。

最小可用配置：

```yaml
log:
  level: info
  file: "/var/log/mosdns.log"

plugins:
  - tag: forward_local
    type: forward
    args:
      concurrent: 2
      upstreams:
        - addr: udp://223.5.5.5
        - addr: quic://dns.alidns.com:853
          bootstrap: "223.5.5.5"

  - tag: main
    type: sequence
    args:
      - exec: $forward_local

  - tag: srv
    type: udp_server
    args:
      entry: main
      listen: :53
```

```sh
./mosdns-rs --check -c config.yaml     # 先校验，返回 0 表示可用
./mosdns-rs -c config.yaml             # 启动
dig @127.0.0.1 example.com
```

## 支持的插件

| 类别 | 已实现 |
|---|---|
| 执行器 | `sequence`、`cache`（lazy 命中 + TTL 改写）、`hosts`、`redirect`、`forward`、`fallback`、`ipset`、`ttl`、`reject`、`accept`/`goto`/`jump`/`return`、`prefer_ipv4`、`only_ipv4` |
| 匹配器 | `qname`、`qtype`、`client_ip`、`resp_ip`、`has_resp`（支持 `!` 取反与 `&文件` 形式） |
| 数据源 | `domain_set`、`ip_set`（文本 CIDR / mmdb） |
| 服务端 | `udp_server`、`tcp_server` |

`exec: only_ipv4` 用于整体禁用 IPv6：AAAA 一律返回 **NODATA**（NOERROR + 空 answer + SOA/30s），
语义与 smartdns 的 `force-AAAA-SOA` 一致 —— 客户端看到的是"该域名没有 AAAA"，不会误判成域名不存在。

## 日志

轮转参数：`max_size_mb`（单文件上限）+ `keep_files`（保留几个文件，**不是天数**）。
旧配置里的 `keep` 仍然可用，启动时会提示改名。

debug 级别下每条查询一行（含完整决策链）：

```
q id=1 udp client=192.168.1.10 qname=www.example.com. type=1 rcode=0 ans=3 ms=0.17 ttl=5 rb=90 tries=0 edns=0 path=cache_lazy err=-
```

| 字段 | 含义 |
|---|---|
| `ttl` | 答案里的最小 TTL（lazy 命中会被改写为 5） |
| `rb` | 实际发出的响应字节数（UDP 截断后） |
| `tries` | forward 派发了几轮（1 = 一次成功，>1 = 触发了 500ms 重发） |
| `edns` | `0` 无 EDNS0 / `1` 有 EDNS0 / `2` EDNS0 且带 DO 位 |

**失败样本落盘**（借鉴 smartdns 的 `debug-save-fail-packet`）。
查询最终失败、返回 SERVFAIL，或耗时 ≥ 2000 ms 时，把现场写成一个文件，包含

- 元信息：时间、客户端、qname/qtype、rcode、耗时、决策链、错误
- 每一轮上游尝试的结果与时刻（`tcp://1.1.1.1 err @501ms: ...`）
- 原始查询报文的 hex（`xxd -r -p` 可还原成二进制）

**启用条件（缺一不可）**：

1. `log.level: debug`
2. 配置了 `log.file`（没有文件日志时该功能无意义，直接不生效）
3. **显式配置了 `log.fail_dir`**（没有默认值，不写就等于关闭）

```yaml
log:
  level: debug
  file: "/var/log/mosdns.log"
  max_size_mb: 10     # 可省：默认 64
  keep_files: 5       # 可省：默认 5（保留几个轮转文件）
  fail_dir: "/var/log/mosdns-fail"   # 必填，无默认值
  fail_per_min: 20       # 可省：默认 20（每分钟最多写几个）
  fail_keep_days: 3      # 可省：默认 3（保留天数）
  fail_max_mb: 200       # 可省：默认 200（目录总大小上限，超了从最旧删）
```

`fail_dir` 建不出来（目录不可写 / 挂载点没挂）时只打一条 WARN，功能自动禁用，不影响 DNS 转发。
`fail_keep_days` / `fail_max_mb` 的清理在启动时做一次；**v1.1.8起**由进程内独立后台线程`failclean`每60秒清理一次，与是否有新失败样本写入无关（到期/超额文件最多滞后60秒删除）。`dump()`写入路径仍保留最多每小时一次的兜底清理（v1.1.4修复：旧版只在累计写入数恰好为200的倍数时清理）。v1.1.7及以前只在写入时触发，长时间无新失败样本时过期文件会一直留盘。

debug 查询行中的 `qname` 为日志安全转义形式：普通可见 ASCII 原样；反斜线为 `\\`；空格、控制字符及非 ASCII 字节为 `\DDD`（如空格 `\032`、0x06 `\006`、U+FFFD 的 UTF-8 字节 `\239\191\189`）。失败样本 header 的 qname 同样转义；文件名仍只保留安全字符。

## 命令行

```
-c, --config <file>          配置文件
-p, --port <port>            覆盖所有 server 的监听端口（调试用）
    --check                  只校验配置并退出（0=OK，1=失败；servers=0 也判失败）
    --version                打印版本
    --log-file <file>        覆盖配置里的日志路径
    --dump-ipset <mmdb>      把 mmdb 转成 CIDR 文本（核对 ip_set 内容）
    --ipset-add <set> <cidr> 通过 netlink 写一条 ipset（自检）
    --ipset-bench <set> <n>  连续写 n 条并统计耗时
```

## 设计要点

**线程模型**：上游查询用阻塞 IO（`TcpStream` / `rustls StreamOwned` / 同步 QUIC 封装）；
UDP 服务端是线程池 + 弹性溢出线程 —— worker 忙超过 10 ms（说明卡在回源）就让新包走一次性线程，
避免回源阻塞造成队头堵塞。异步只用在 HTTP/2、HTTP/3 与 QUIC 客户端内部。

**上游重试**：单条查询总预算 5 s；每 500 ms 检查一轮（最多 4 轮），只向尚未回坏 rcode 且当前没有在途请求的上游派发。
v1.1.7 **单飞**：`inflight[i]` 在该上游 Ok/Err 返回前为 true，期间的新波次不再重复派发——首次回复>500ms的慢上游（如 `jddebug` 约1–2s才回 SERVFAIL）每查询只收到1份，而不会被0/500/1000ms三波各发一份。收到 Err 立即清 inflight，下一500ms波次仍可重试恢复；收到坏 rcode 仍永久标 `bad_done`。只要出现 `NOERROR` / `NXDOMAIN` 立即采用；全部不同上游都是坏 rcode 时取最后一个兜底；Err 与坏 rcode 混合时保持原语义：Err 上游继续重试，直到有好结果或预算结束再用最后的坏响应兜底。被抑制的重复会汇总成 `DEBUG forward dedup: waves=… dispatches=… skipped_inflight=… skipped_bad=… winner=…`。

**DoH 降载（v1.1.4 起，v1.1.7 加强）**：默认每个 DoH 上游最多 **4** 个在途请求（`DOH_MAX_INFLIGHT=4`，可在该 upstream 下用 `max_inflight: 2..64` 覆盖；v1.1.6及以前固定8）。
HTTP 429/5xx/其它非 200 是完整收到的应用层响应：**不清空共享 h2 连接缓存**，不立即重试；
429 优先按 `Retry-After`（缺省 1 s），5xx 从 500 ms、其它 4xx 从 2 s 起按连续失败轮次指数退避（上限分别 30 s / 5 s / 30 s）。
冷却期内快速返回错误，让 forward 同批其它上游先答；冷却生效期间并发在途请求即使有成功响应也不会提前解除冷却。**v1.1.7 健康观察期**：距最后一次应用层失败必须已过 `HEALTHY_RESET_AFTER_SECS=10s` 且当前无冷却，HTTP200 才把 level 清零；之前的成功不会清零，所以间歇性429会真正升级 level1→2→…（冷却1s→2s→4s…，429封顶30s、5xx封顶5s）。只有 TCP/TLS/h2/读 body 等传输层错误才失效缓存，并只失效实际出错的那条连接（按连接 id + 目标地址匹配），随后重试一次。
新退避轮次日志：`doh backoff <ms> (level N) after <status> on <ip>; ok=… http429=… http5xx=… httpOther=… transportErr=… cooldownSkips=… episodes=…`。计数为该 upstream 进程生命周期累计；`cooldownSkips` 是冷却期被直接快速拒绝的调用次数（含 forward 各波重试）。`doh <ip> 连续2次5xx` 改为仅当 `AddrPicker::mark_bad` 真正推进当前地址时记 `已切换下一个地址`，并发晚到的同地址5xx不会再重复喊“换地址”。

**失败处理**：不设 60 s 断路器；上游失败就失败，其它上游照常答。WARN 失败日志按「上游名 60 s 一条」限频。

**ipset**：`NFNL_SUBSYS_IPSET` 消息直接下发，`-exist` 语义通过把内核的 `IPSET_ERR_EXIST`
视为成功实现；netlink 不可用时自动回退到外部 `ipset` 命令。

**缓存**：LRU + 可选 lazy 窗口。lazy 命中返回陈旧值并把 TTL 改写为 5 s，
同时后台异步刷新，避免客户端长期缓存过期数据。
v1.1.4 起刷新由 `cache` 插件内固定 `LAZY_WORKERS = 8` 个线程（`lazy-0..7`）执行，等待队列 `LAZY_QUEUE_CAP = 1024`；同一缓存键在排队/刷新期间只保留一个任务（`inflight`），队列满时丢弃本次后台刷新（旧值已返回，下次命中再试），不会创建额外线程。
v1.1.7 队列满时累计 `lazy_dropped` 并更新历史最高水位 `lazy_max_queue`；首次丢弃与之后每100次输出 `DEBUG lazy refresh queue full: dropped N refresh(es) total (cap=1024, max_queue_depth=…)`。正常未满时不增加日志。

## 版本历史（1.1.x）

- **1.1.8**（当前版本）：修复faildump保留期在“长时间无新失败样本”时不生效的遗留BUG；新增独立线程`failclean`每60秒按保留期/总大小清理，不依赖`dump()`写入。新增单测用真实mtime验证无新写入仍删过期文件、保留未过期文件。
- **1.1.7**：针对隔夜复盘——forward 单飞，同查询同上游在途期间不再被500ms波次重复派发（Err/坏rcode语义保持1.1.6）；DoH默认在途上限8→4并支持upstream `max_inflight`，退避等级需10秒健康观察期才清零；新增forward dedup/lazy丢弃/DoH累计计数观测；坏地址切换日志仅真实切换时输出。
- **1.1.6**：canary 压测发现 1.1.4/1.1.5 把「跳过重发」扩到了 Err 上游并过早返回混合结果，会在 DoH 冷却 + DoQ 短暂断连时把单个 tcp 坏 rcode 直接透成 SERVFAIL；现收窄为**仅跳过已回坏 rcode 的上游**，Err/超时恢复语义与 v1.1.3 一致，并新增回归单测。其余修复同 1.1.4/1.1.5。
- **1.1.5**：修正 DoH 退避状态在并发突发中的竞态：冷却生效期间，另一条在途请求的成功响应不再提前清掉冷却/退避等级（压测中曾出现同波 429 反复重新开闸）；其余同 1.1.4。（仅 canary 验证过，未正式上线，由 1.1.6 取代。）
- **1.1.4**：DoH 429/5xx 不清共享 h2 连接 + `Retry-After`/指数退避 + 每上游 8 并发上限；lazy 刷新改有界线程池；faildump 保留期改按小时时间触发；qname 日志/失败样本字段转义；forward 后续波次跳过已回坏 rcode 的上游；GitHub Actions 双架构发布。
- **1.1.3**：修复 lazy 刷新被旧响应短路。
- **1.1.2**：faildump 同名同类型每小时限一条；修正 `Instant` 下溢。
- **1.1.1**：glibc 2.17 基线、多地址切换、DoH 5xx 带地址、硬失败快速返回、移除断路器。

## 性能

同一台 4 核 ARMv8（Cortex-A53 级，1.8 GB RAM）上与原版对比：

| 指标 | mosdns (Go) v5.1.3 | mosdns-rs |
|---|---|---|
| 本地作答吞吐 | 6.7k qps / 331 µs | **19k qps / 105 µs** |
| 稳态 2000 qps CPU | 1.2 核 | **0.5 核** |
| 内存 RSS | 19–20 MB | **8–10 MB** |
| 二进制体积 | 15.1 MB | 3.9 MB (arm64) / 4.6 MB (x86-64) |

## 与上游 mosdns 的差异

- 只实现了上述插件子集（未实现 `nftset`、`ecs_handler`、`forward_edns0opt`、`rate_limiter`、
  `reverse_lookup`、`arbitrary`、`sleep`、`api` / `metrics`）
- 入站只有 UDP/TCP（没有 DoH / DoQ 服务端）
- EDNS0 保持 v5.1.3 语义（原样透传客户端 option）
- 遇到未实现的插件类型会告警并忽略，不会中断启动

## 致谢

- [mosdns](https://github.com/IrineSistiana/mosdns) —— 配置格式与插件语义的来源
- [smartdns](https://github.com/pymumu/smartdns) —— 上游重试切片、失败隔离、AAAA NODATA 的参考
- [quinn](https://github.com/quinn-rs/quinn) / [rustls](https://github.com/rustls/rustls) /
  [h2](https://github.com/hyperium/h2) / [h3](https://github.com/hyperium/h3) —— 传输层实现
