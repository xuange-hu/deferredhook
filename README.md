# deferredhook


[![ci](https://github.com/xuange-hu/deferredhook/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/deferredhook/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/deferredhook/releases/tag/v1)

**延迟工具结果绕过：serialize→validate→resolve 往返后，攻击者控制的 mapping 变成 ToolReturn / 文件对象，摘要也被采信。deferredhook 用状态机把「往返产生新对象」钉在轨迹那一步。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd deferredhook
python -m pip install "deferredhook @ git+https://github.com/xuange-hu/deferredhook@v1"
python -m deferredhook --trace config/trace.jsonl
python -m deferredhook --trace config/trace.jsonl --format json
python -m deferredhook --trace config/trace.jsonl --fail-on critical
```

第一条命令输出：

```text
deferredhook report
  scanned   : 5
  findings  : 3
  [critical] DH001 trace.jsonl:3 deferred result becomes file
             evidence: DocumentUrl from mapping
  [high    ] DH002 trace.jsonl:2 resume token reused
             evidence: token=abc used 2x
  [high    ] DH003 trace.jsonl:5 delegated result forwarded
             evidence: forward delegated_results
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| DH001 | critical | a deferred tool result round-trip produces a file/ToolReturn object |
| DH002 | high | the same resume token validates more than one result |
| DH003 | high | sub-agent delegated_results forwarded without revalidation |
| DH004 | medium | a digest carried through serialization is trusted |

## 设计要点

- Input is JSONL: each line has step, kind and detail; a malformed line becomes an explicit error, never a silent skip.
- State machine tracks a serialize→validate pair; if validate produces a file-shaped object the chain is critical.
- Resume-token reuse is detected by counting tokens across serialize/resolve steps.
- Forwarded sub-agent results are reported separately from local round-trips.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-149781：HandleDeferredToolCalls / delegated_results() 的序列化往返让文件形状映射重新成为文件。与 hookplane 的静态 hook 不同：这里审的是事件序列而非配置。

## 许可

MIT — xuange-hu
