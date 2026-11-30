# 架构

netk 的约束是三件事同时成立：**零第三方依赖**、**单文件可分发**、**同一份代码既给人看也给 agent 读**。
0.2.0 的重构只处理"怎么组织代码"，没有动摇这三条。

## 目录

```text
netk.py                    开发期启动壳：python netk.py ...（把 src 放进 sys.path）
src/netk/
  __init__.py              公开 API 汇总（探测函数 + 契约常量）
  __main__.py              python -m netk
  cli.py                   argparse、全局参数、唯一写 stdout 的地方
  contract.py              退出码、error_type 枚举、NetkError、envelope、Console
  targets.py               host:port 解析、getaddrinfo、TCP 连接、系统 DNS、本地地址
  render.py                每个命令一个人类渲染器，输入就是同一份 payload
  slo.py                   --slo 表达式求值
  dns/
    codec.py               线格式：构造查询、解析响应、类型化 rdata
    resolver.py            系统解析器发现（resolv.conf / 注册表 / env / fallback）
    client.py              UDP / TCP / DoT / DoH 传输与降级策略
  commands/
    ping.py                ICMP → raw → TCP 的分级降级与统计
    dns.py                 多类型合并、逐类型明细、部分失败保留
    tcp.py                 端口可达性（dns 只解析一次）
    tls.py                 握手、证书解码、有效期判决
    http.py                分阶段计时 + chunked/gzip 解码 + 重定向
    doctor.py              本机事实采集
    schema.py              契约的 JSON Schema
tests/
  conftest.py              离线服务器：DNS(UDP/TCP)、DoT、DoH、HTTP、TLS
  test_contract.py 等      按契约 / 协议 / 命令分文件的 pytest 套件
tools/build_single.py       zipapp 打包成 dist/netk.pyz
```

## 一次调用的数据流

```text
argv ──► cli.build_parser ──► args
                                │
                                ▼
                     COMMANDS[cmd].run(args)          # 纯逻辑，只返回 dict
                                │  NetkError 可随时抛出
                                ▼
                     payload = envelope(...)          # ok/cmd/rc/error_type/error 固定在前
                                │
                     ┌──────────┴──────────┐
                     ▼                     ▼
              --slo 求值            （无 slo 时跳过）
                     │
                     ▼
          as_json ? json.dumps : render.*(payload)
                     │
                     ▼
                 exit(payload["rc"])
```

两条硬规则：

1. **命令不打印任何东西，也不 `sys.exit`。** 它们返回 payload 或抛 `NetkError`；
2. **渲染器不计算任何东西。** 字段缺失就显示 `-`，绝不自己补一个"看起来对"的数。

这两条让 `--json` 与人类输出不可能给出不同的结论，也让单测可以只调 `run()` 而不用抓 stdout。

## 契约

```json
{"ok": true, "cmd": "dns", "rc": 0, "error_type": null, "error": null, ...payload}
```

| 字段 | 含义 |
|---|---|
| `ok` | 工具是否完成了工作，与"检查是否通过"无关 |
| `rc` | 0 通过 / 1 否定 / 2 用法 / 4 SLO 预算 / 70 内部 / 124 超时 / 130 中断 |
| `error_type` | `usage` `dns` `connection` `timeout` `tls` `http` `slo` `internal` |

`contract.envelope()` 固定前五个键的顺序，`ordered()` 在序列化前再兜一次底，保证 `jq '.ok'` 之外按位置解析的脚本也不会被字段顺序坑到。

`netk schema --json` 由 `commands/schema.py` 生成，包含 `$defs`（slo / stats / record / phases）和 `x-netk-payload`（每个命令保证存在的字段），可直接用于 CI 校验或 agent 的 tool schema。

## 失败如何分类

`NetkError(error_type, message, rc)` 是唯一的失败通道。选择规则大致是：

| 现象 | error_type | rc |
|---|---|---|
| 名字解析不出来 | `dns` | 1 |
| 端口拒绝 / 无路由 | `connection` | 1 |
| 连接或读取超时 | `timeout` | 124 |
| 证书校验失败 / 握手失败 | `tls` | 1 |
| 响应格式不是 HTTP | `http` | 1 |
| 参数不合法 | `usage` | 2 |
| 未预期异常（最后兜底） | `internal` | 70 |

超时与否定结论分开，是因为"没回包"和"回了坏包"对排障意味着不同的下一步。`ping` 全丢记 `124`，部分丢包记 `1`。

## 几个实现上的取舍

**DNS 的传输降级。** UDP（EDNS0，1232 字节）→ 超时后 TCP → 仍失败则把"下一步命令"写进错误。UDP 收到 TC 位时直接用 TCP 重取，不把半截答案当完整答案。DoH 走 `ProxyHandler({})`，因为探针要描述真实路径，而不是 `http_proxy` 希望它走的路。

**HTTP 的 body 处理。** `_Feed` 是一个按需拉取的缓冲器：chunk 解析器和 content-length 分支共用它，既不会一次性读完 100 MB，也不会把 chunk 框架字节算进 `size`。gzip/deflate 用标准库解压，截断的 body 不解压并在 `decode_error` 里说明原因。

**证书解码。** 校验失败时重连一次、以 `CERT_NONE` 拿 DER，再借 `ssl._ssl._test_decode_cert` 解析；临时 PEM 在 `finally` 删除。`verified` 仍然是 `false`，`-k` 才会出现 `verify_skipped`——从不悄悄降级。

**ICMP 权限。** `SOCK_DGRAM` → `SOCK_RAW` → TCP，实际方法写进 `method`。权限不足不是错误，而是一个需要被披露的事实。

## 加一个命令

1. 在 `commands/` 新建模块，实现 `run(args) -> dict`，用 `envelope()` 开头；
2. 失败只抛 `NetkError`，不要打印；
3. `cli.build_parser()` 里加子 parser，`COMMANDS` 里注册；
4. `render.py` 加一个渲染器并放进 `RENDERERS`；
5. `schema.PAYLOAD_KEYS` 补上保证字段；
6. `tests/` 加离线服务与用例（本地 bind，不碰外网）。

## 打包

`tools/build_single.py` 用标准库 `zipapp.create_archive(src, dist/netk.pyz, main="netk.cli:main")`，
所以单文件里是字节码友好的源码 zip，不是 PyInstaller 产物：跨平台、可审计、体积极小。
`zipapp` 生成的 `__main__.py` 会调用 `netk.cli:main`，`main` 返回 int，进程退出码与契约一致。

## 测试策略

- 所有服务本地起：DNS（同端口 UDP+TCP）、DoT、DoH、HTTP（支持 chunked/gzip/close 定界）、自签 TLS；
- 编解码用构造的报文测，不依赖网络；
- 端到端用子进程测退出码与 `--json` 可解析性，并验证 `python netk.py`、`python -m netk`、`dist/netk.pyz` 三个入口；
- 需要 `openssl` 的用例在没有该二进制时 `skip`，不让离线环境红。

## 0.1.0 的兼容性

- `python netk.py <cmd>` 仍然可用（根目录启动壳）；
- `pyproject.toml` 的入口点从 `netk:main` 变为 `netk.cli:main`，`pip install` 后命令名不变；
- 旧的 `netk.dns_query(...)`、`probe_http(...)`、`probe_tls(...)`、`summarize(...)` 位置参数签名保持不变，`netk/__init__.py` 里继续导出；
- 0.1.0 的单文件实现不再随仓库分发，完整源码留在 git 历史（`chore: import netk 0.2.0 baseline` 之前的提交）中，需要对照时用 `git show` 取。
