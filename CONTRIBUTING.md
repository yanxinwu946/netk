# 贡献指南

## 环境

```bash
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

需要 Python 3.9+；打自签证书的测试用例需要 `openssl` 在 PATH 上，缺失时自动跳过。

## 提交前必跑

```bash
python -m ruff check .
python -m ruff format --check .
python -m pytest
```

三条都绿再提交。CI 会在 Ubuntu / Windows / macOS × 3.9 / 3.13 上重复一遍。

## 代码约定

- 子命令 `run(args)` 只返回 payload 或抛 `NetkError`，**不打印、不 `sys.exit`**；
- 人类视图只在 `render.py` 里实现，且不自行计算字段；
- 新增字段要同步 `commands/schema.py` 的 `x-netk-payload`；
- 运行时不得引入第三方依赖，网络行为只走标准库；
- 测试中的服务必须本地 bind，不依赖外网。

## 提交信息

Conventional Commits，一行标题 + 可选正文：`feat(dns): ...`、`fix(http): ...`、`docs:`、`ci:`、`refactor:`、`test:`、`chore:`。

## 发布

1. 改 `src/netk/contract.py` 的 `VERSION`、`pyproject.toml` 的 `version`、`CHANGELOG.md`；
2. 提交后打标签 `git tag -s v0.2.1`（或 `git tag v0.2.1`）；
3. `git push origin main --tags`：`release.yml` 构建 sdist/wheel、校验、装到干净 venv 冒烟，然后经 Trusted Publishing 发到 PyPI，并把产物挂到 GitHub Release；
4. 首次发布前需在 PyPI 的 *Publishing* 页面为本仓库配置 trusted publisher（workflow: `release.yml`，environment: `pypi`），TestPyPI 同理（environment: `testpypi`）。
