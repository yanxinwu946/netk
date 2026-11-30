# netk

**零依赖、单文件分发、把网络诊断变成 agent 能直接读的命令。**

[![CI](https://github.com/yanxinwu946/netk/actions/workflows/ci.yml/badge.svg)](https://github.com/yanxinwu946/netk/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/netk-cli)](https://pypi.org/project/netk-cli/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)]()
[![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-success)]()
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-84%20passed-brightgreen)](tests/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)]()

`ping` · `dns` · `tcp` · `tls` · `http` · `doctor` · `schema` · 统一 JSON 契约 · 无配置 · 无状态

```console
$ netk tls github.com
TLS github.com:443  -> 20.247.166.64
  version   TLSv1.3   cipher TLS_AES_128_GCM_SHA256 (128 bits)   alpn h2
  verified  yes
  subject   github.com
  issuer    Sectigo Public Server Authentication CA DV E36
  valid     Oct 30 00:00:00 2026 GMT  ->  Jan 27 23:59:59 2027 GMT   (59 days left)
  san       github.com, www.github.com
  timing    connect 0.8 ms  handshake 294.7 ms
```

```console
$ netk http https://github.com --json
{"ok":true,"cmd":"http","rc":0,"url":"https://github.com","status":200,"reason":"OK",
 "phases":{"dns_ms":14.0,"connect_ms":0.9,"tls_ms":303.3,"write_ms":0.1,
           "wait_ms":102.6,"transfer_ms":198.9,"total_ms":644.9},
 "tls":{"version":"TLSv1.3","cipher":"TLS_AES_128_GCM_SHA256"}, ...}
```

## 两种形态，同一份代码

- **源码是标准包**：`src/netk/` 下的普通 Python 包，可导入、可测试、可静态检查，`python -m netk` 直接跑；
- **分发仍是单文件**：`python tools/build_single.py` 用标准库 `zipapp` 打成 `dist/netk.pyz`，拷到离线机器上 `python netk.pyz dns ...` 即可，不装任何东西；
- **老用法不变**：仓库根目录的 `netk.py` 是启动壳，`python netk.py ping 1.1.1.1` 依然有效。

零第三方运行时依赖，ICMP / DNS / TLS / HTTP 全部走 `socket` / `ssl`，`subprocess` 数为零。

## 为什么不是 ping / dig / curl 的包装

因为**包装就得解析人类输出，而人类输出会随语言、版本、终端变**。

中文 Windows 的 `ping` 打印"来自 x 的回复: 字节=32 时间=3ms TTL=64"，Linux 打印 `64 bytes from ... time=3.1 ms`，macOS 又是另一套；`dig` 在 Windows 上根本不存在；`curl -w` 的字段要自己拼格式串。每换一个环境，解析器就得重写一遍。

netk 的做法是**直接说协议**，三个平台给出同样的 JSON。

## 快速开始

```bash
# 从 PyPI 安装（推荐）
pip install netk-cli
netk dns github.com A AAAA MX

# 或者直接跑源码，不需要安装
python netk.py ping 1.1.1.1
python -m netk doctor

# 开发模式
pip install -e ".[dev]"

# 想要一个文件
python tools/build_single.py && python dist/netk.pyz --version
```

## 七个子命令

| 命令 | 回答什么问题 | 关键参数 |
|---|---|---|
| `ping` | 通不通、多快、丢多少 | `-c` `-i` `-s` `-p` `--method auto\|icmp\|tcp` `--ip v4\|v6` |
| `dns` | 记录是什么、谁在应答、快不快 | 多类型、`--server` `--tcp` `--dot` `--doh` `--doh-get` `--retries` |
| `tcp` | 端口开不开、握手几毫秒 | 多端口、`--banner` |
| `tls` | 证书是谁签的、几天后过期、ALPN | `-k` `--days` `--servername` |
| `http` | 一次请求的时间花在哪一段 | `-X` `-H` `-d` `-L` `--max-body` `--headers` `--body` `-k` |
| `doctor` | 本机解析器、出口 IP、代理变量、地址族 | 无参数，纯本地采集 |
| `schema` | 契约的 JSON Schema | `--json` 输出紧凑版 |

每个探测命令共用同一个外形：

```json
{"ok": true, "cmd": "dns", "rc": 0, "error_type": null, "error": null, "...": "payload"}
```

- `ok`：程序是否正常完成了工作，**不代表检查通过**；
- `rc`：结论。`0` 通过、`1` 否定结论（NXDOMAIN / 端口关闭 / 证书无效 / HTTP ≥ 400）、`2` 用法错误、`4` SLO 预算超限、`70` 内部错误、`124` 超时、`130` 中断 —— 和 shell 退出码一致；
- `error_type`：`usage` / `dns` / `connection` / `timeout` / `tls` / `http` / `slo` / `internal`，封闭枚举，模型可以写分支。

`netk schema --json` 输出可直接喂给校验器；`x-netk-payload` 里列出每个命令保证存在的字段。

## 给 CI 用：`--slo`

一个数字往往不够判断"够不够快"。`--slo` 把观测值变成门槛，用点号路径引用 payload 字段：

```bash
netk ping 1.1.1.1 --slo "stats.avg_ms<50,stats.loss_pct<=1"     # 违反则退出 4
netk http https://api.example.com --slo "phases.total_ms<500,status<400"
netk tls example.com --days 30 --slo "days_left>=30"
```

返回码优先级：探测本身已经给出 `1`（否定）或 `124`（超时）时保留更具体的结论，`4` 只在探测通过、预算不达标时出现。检查明细写在 `payload.slo` 里。

## 四个刻意的设计

**1. ICMP 权限分级，失败自动降级。**

Linux 上 `SOCK_DGRAM + IPPROTO_ICMP` 可能免 root（取决于 `ping_group_range`），Windows 上 raw socket 必须管理员。netk 按 `dgram → raw → TCP 握手` 依次尝试，**并把实际用的方法写进 `method` 字段**。所以你不会看到"平均延迟 3ms"却不知道那其实是 TCP 握手时间。

**2. DNS 自己解包，UDP 超时自动转 TCP，还支持 DoT / DoH。**

类型化记录（A / AAAA / CNAME / MX / TXT / NS / SOA / SRV / NAPTR / CAA / PTR / HTTPS / DS / TLSA）、压缩指针、EDNS0。默认读系统解析器（`/etc/resolv.conf` 或 Windows 注册表，不是硬编码 8.8.8.8），并标注 `resolver_source: system | env | fallback`。UDP 被截断会自动重试 TCP；整个网络封 53 时错误信息直接给出下一步命令：

```console
$ netk dns github.com TXT
netk: timeout: no UDP reply from 192.168.1.1:53 in 5.0s; TCP retry failed (...);
  if this network filters DNS, add --doh https://dns.alidns.com/dns-query

$ netk dns github.com TXT --doh https://dns.alidns.com/dns-query
;; github.com @ dns.alidns.com#443 (doh)  NOERROR
;; query_time 144.4 ms
  ... 18 条 TXT，一条不缺
```

**3. HTTP 按阶段计时，并且真的读懂 body。**

DNS / TCP / TLS / 写入 / 等待首字节 / 传输，六个阶段各自计时，对齐 curl 的 `NAMELOOKUP→CONNECT→APPCONNECT→STARTTRANSFER` 口径。`Transfer-Encoding: chunked` 会被逐块解码，`Content-Encoding: gzip/deflate` 会被解压；`size` 是解压后字节数，`wire_size` 是线上字节数，两个都留着，压缩收益一眼可见。

```console
$ netk http https://github.com
200 OK  https://github.com
  HTTP/1.1  20.247.166.64:443  65536 B (94949 B on the wire, gzip)  (truncated)
  tls TLSv1.3  TLS_AES_128_GCM_SHA256
  DNS      11.9 ms  █···························
  TCP       0.8 ms  ····························
  TLS     287.6 ms  ████████████················
  Send      0.0 ms  ····························
  Wait    102.9 ms  ████························
  Read    230.9 ms  ██████████··················
  Total   619.6 ms
```

**4. 输出只有一条路径。**

子命令只返回 payload，`cli.main` 是唯一写 stdout 的地方；人类视图和 `--json` 渲染的是同一个对象，不可能漂移。错误也一样：`NetkError` 变成 `ok:false` 加同样的信封，机器永远不用解析散文。

## 一个真实案例：`github.com TXT` 查不出来

第一次跑就撞上了：`TXT` 记录 18 条、响应超过 1232 字节，本地 DNS 不回 UDP，TCP 53 又被网络拦掉。上面的错误信息里带着**下一步该执行的命令**，而不是一句 "query failed"。这正是改 0.2.0 时把 DoH GET/POST 和 EDNS0 补全的直接原因。

## 给 AI 用

三条约定，写进系统提示即可：

```text
netk 是网络诊断工具，输出 JSON，rc 就是结论：
  netk ping <host> --json            # rc 0 通，1 部分丢包，124 全丢/超时
  netk dns <name> <TYPE> --json      # 先看 rcode，再看 answer，queries 有逐类型明细
  netk tcp <host> <port> --json      # state=open|closed|filtered，addresses 是解析结果
  netk tls <host> --json             # verdict.valid、days_left、chain
  netk http <url> --json             # phases 里最大的那段就是瓶颈
  netk doctor --json                 # 解析器、出口 IP、代理变量：先确认环境
rc=124 是超时，不代表服务挂了；error_type=dns 说明还没连上，先查解析。
netk schema --json                  # 契约的 JSON Schema，可先校验再信任
```

## 借鉴了什么，以及不做什么

| 来源 | 学到的 |
|---|---|
| httpstat / curl `-w` | 分阶段计时口径，以及 Windows/Unix 一致的时间线表达 |
| doggo / dog | 类型化记录 + 表格给人、JSON 给机器、顺手报 query time |
| mtr / ping | 统计口径：loss / min / avg / max / mdev / jitter |
| iputils 的权限实践 | `SOCK_DGRAM` 优先、失败原因分开报告 |
| RFC 8484 / RFC 7858 | DoH 的 GET 与 POST、DoT 的 853 端口和 SNI 规则 |

**明确不做**：traceroute（mtr 已经很好）、端口扫描（nmap）、压测（wrk / hey）、抓包（tcpdump）、证书链完整校验（那是 sslyze 的活）、HTTP/2 帧级分析。netk 的边界是**一次探测，一个答案**。

## 工程状态

- 源码按协议拆包，见 [ARCHITECTURE.md](ARCHITECTURE.md)；
- 84 项离线测试：自建 UDP/TCP DNS、DoT、DoH、HTTP（含 chunked/gzip）、自签 TLS 服务，不依赖外网；
- 无配置文件、无缓存、无历史、无持久状态；唯一的临时文件是解码自签证书用的 PEM，`finally` 里删除；
- 只做主动探测，不修改远端、不写远端；
- `ruff check` / `ruff format --check` / `pytest` 进 CI，三平台 × Python 3.9 / 3.13。

```bash
pip install -e ".[dev]"
python -m pytest
python -m ruff check . && python -m ruff format --check .
```

## Roadmap

- [x] `--slo` 阈值退出码（给 CI 用）
- [x] JSON Schema 导出
- [x] `netk doctor`：出口 IP、解析器、代理一致性一次体检
- [x] DoT / DoH（GET + POST）
- [x] chunked / gzip 响应解码
- [ ] `netk trace`：UDP 递增 TTL，补上 mtr 没覆盖的单路径场景
- [ ] DoQ 传输
- [ ] 可选 HTTP/2（`--http2`）用于对比协商开销

## License

MIT
