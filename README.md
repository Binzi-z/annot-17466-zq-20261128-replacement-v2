# 抽象内存保护模型离线复核器

题面见 `task/PROMPT.txt`。本仓库在原有的合成输入与输入检查（`fixture.json`、
`fixture_test.go`，保持通过）之外，实现了一个仅依赖 Go 标准库的离线复核器，
对“写/执行按物理页互斥（W^X）”的公开模型做全合法前缀复核。

- 模型语义、确定/可能世界、不确定项与异常处理：见 [`MODEL.md`](MODEL.md)
- 快速演示：`go run ./cmd/mpv demo`
- 测试：`go test ./...`

## 能力对照题面

| 题面要求 | 落点 |
| --- | --- |
| Windows Go 标准库、离线、合成数据 | 无外部依赖、无平台 API；实例均在 `internal/demo` |
| W/X 按物理页互斥，不只查虚拟窗口 | 物理段 `W∩X`；`TestPhysicalNotVirtual` |
| 每路独立映射代，旧别名确认前有效 | 生命周期 active/pending；代严格递增校验 |
| 确认可先于别路提交、确认带生效条件 | DAG order ideal + `require` 条件求值 |
| 验证所有合法前缀的 R/W/X 状态 | 理想格 DFS 穷举，独立参考逐理想核对 |
| 最短前缀 + 最小物理页段见证 | `Report.Shortest` / `Report.Smallest` |
| 保持互斥的重排对照 | 两档安全交错搜索（严格 / 仅确定世界），含完备性标注 |
| 屏障是否真能消除所有见证 | `AnalyzeBarrier` 弱/强屏障对照 |
| 无法证明的范围保留不确定项 | 确定/可能双世界 + 不确定项，不默认放行 |
| 矛盾部件单独解释 | `Validate` 隔离，引擎不运行 |
| 多级别名、半开边界、失效重报、两路短暂暴露 | `demo` 七个实例 + 矛盾实例 |
| 规模数据不逐页展开 | 区间段符号代数 + 有界 BFS，TB 级实例验证 |
| 独立参考核对失效条件修改的复核范围 | `internal/ref` 逐页参考 + 条件变异 diff |

## 目录

```
internal/mpm/ivl    溢出安全的半开区间段集合代数
internal/mpm        模型、校验、穷举/有界引擎、安全重排、屏障分析
internal/ref        独立逐页参考实现、双向核对、条件变异
internal/demo       合成实例库
cmd/mpv             命令行入口
examples/           实例 JSON 样例
fixture.json        原有合成输入（未改动）
fixture_test.go     原有输入检查（保持通过）
```
