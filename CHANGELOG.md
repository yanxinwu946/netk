# Changelog

## 0.2.0

架构重构 + 功能补齐。对外命令名、JSON 字段和 0.1.0 的函数签名保持兼容。

### 架构

- 单文件拆为 `src/netk/` 包：`contract` / `targets` / `dns`（codec、resolver、client）/ `commands` / `render` / `slo` / `cli`。
- 子命令只返回 payload，`cli.main` 成为唯一输出点；人类视图与 `--json` 共用同一份对象。
- 新增 `python -m netk`、`python tools/build_single.py`（标准库 zipapp → `dist/netk.pyz`）。
- 根目录 `netk.py` 降级为启动壳；0.1.0 实现不再随包分发，源码保留在 git 历史中。
- 删除与 pytest 套件重复的 0.1.0 unittest 文件、未引用的 `_connect` 辅助函数，以及仅供旧测试使用的 `_qname` / `_read_name` 别名。
- 工具链：pytest（84 项离线测试）、ruff check/format、CI 三平台 × 3.9/3.13。

### 新增功能

- `--slo "field<number,..."`：把观测值变成 CI 门槛，违反退出 4；`payload.slo` 记录明细。
- `netk schema`：契约的 JSON Schema（含 `$defs` 与 `x-netk-payload`）。
- `netk doctor`：本机解析器、出口 IP、代理变量、地址族与一致性检查。
- DNS over TLS（`--dot`）、DoH GET（`--doh-get`）、`--retries`。
- DNS：NAPTR / DS / TLSA 解码；EDNS0 OPT 记录跳过；逐类型 `queries` 明细；部分解析器失败仍保留答案。
- HTTP：chunked 解码、gzip/deflate 解压（`size` vs `wire_size`）、`--no-decode`、重复 `Set-Cookie` 保留为列表、HEAD 语义、`content_length`。
- TLS：`--days` 阈值、`--servername`、`chain`、`cipher_bits`、IP SAN。
- 全局参数（`--json` / `--no-color` / `--slo`）可放在子命令前后任意位置。

### 修复

- EDNS0 查询缺少 OPT 的根域名，导致严格的 DoH 服务端返回 HTTP 400。
- 压缩指针 / 标签越界未做边界检查，畸形响应可能抛裸 `struct.error`。
- Windows 上 UDP 收到 ICMP 端口不可达（`WSAECONNRESET`）被当成内部错误，现按超时处理并触发 TCP 重试。
- DoT 握手后误操作已 detach 的底层 socket（`WinError 10038`）。
- 多值 RDN 证书（`getpeercert` 的嵌套结构）解析崩溃。
- HTTP content-length 分支的 `last_error` 未绑定、`final_url` 永远等于首个 URL。
- `tcp` 多端口探测复用解析结果时端口未同步。
