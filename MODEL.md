# 抽象内存保护模型（MPM）离线复核器

只依赖 Go 标准库，运行于 Windows（无平台相关调用，同样可在其他系统构建）。
全部地址、别名、事件均为合成数据，复核器不访问任何真实硬件或固件镜像。

## 1. 模型语义

### 1.1 权限与 W^X

权限是位掩码 `R | W | X`。公开不变量：**同一物理页上写权限与执行权限互斥（W^X）**。
判定始终在**物理页段**上做 `W∩X`，虚拟窗口是否重叠与结论无关
（测试 `TestPhysicalNotVirtual` 用虚拟不相交、物理重叠的输入锁定此行为）。

### 1.1 带偏移的区间别名

别名把虚拟半开区间 `[VLo,VHi)` 映射到物理段：

```
PhysLo = PBase + Offset
PhysHi = PhysLo + (VHi - VLo)      // 半开
```

`Offset` 允许物理段相对 `PBase` 平移（可为负）。任何 `int64` 加法溢出
都会让该别名进入“范围不可证明”状态并登记不确定项，绝不静默回绕。

### 1.3 每路独立映射代

每路处理器（lane）维护独立、严格递增的映射代（generation）。
同一路复用代、或代不随输入顺序递增，都在 `Validate` 阶段判为矛盾部件。

### 1.4 失效与确认的生命周期

别名生命周期：`absent → active → pending → dead`。

- `map`：安装别名（active），携带初始权限；
- `perm`：对在效（active/pending）别名做权限转换；
- `invalidate`：发起失效，别名进入 pending，**旧别名在确认前仍有效**；
- `confirm`：仅当其全部生效条件（`require` 中的事件）都已出现在当前
  合法前缀中时才真正拆除（dead）；条件未满足则别名继续有效；
- `barrier`：排序锚点，本身不改变权限。

“确认可能先于别路提交”由 DAG 天然表达：不同路的事件之间没有隐式顺序，
任何满足前驱约束的事件集合都是合法前缀。

### 1.5 合法前缀 = DAG 的 order ideal

合法事件先后由两类边构成 DAG：

1. 同一路内的程序序（输入顺序）；
2. 显式 `order` 边。

DAG 的每个 **order ideal**（前驱封闭的事件子集）是一个合法事件前缀；
每个理想的任意拓扑线性化是一条合法交错。小实例对所有理想穷举，
并单独统计线性化（交错）总数。

### 1.6 确定世界与可能世界

- **确定 W∩X**：仅由生命周期状态明确的在效别名贡献；
- **可能 W∩X**：把“confirm 已提交但生效条件尚未满足”的别名按最不利
  情况计入后得到的 W∩X。可能世界中超出确定世界的部分登记为
  不确定项，既不默认放行也不谎报为确定违规。
- 若某生效条件与 confirm 在 DAG 上互不可达（不可能同属一个理想），
  额外登记“生效条件不可达”不确定项。

## 2. 复核产物

每次穷举输出：

- 合法前缀数与合法交错数；
- **最短违规前缀**（确定见证中前缀长度最小）及其物理段；
- **最小物理页段**（段页数最小，同长取下界最小）；
- 全部确定见证列表；
- **保持互斥的重排**，分两档如实标注：
  - *严格安全*：一条每个前缀连“可能 W∩X”都为空的合法交错；
  - *仅确定世界安全*：确定 W∩X 恒空，但中途仍残留可能世界 W∩X
    （同时出现在不确定项中）。
  穷举证明某档不存在时明确标注，截断时不做任何不存在性断言；
- 不确定项列表（范围不可证明、可能 WX、穷举截断等）；
- 异常部件（失效重报、确认重报、对死别名校验、权限转换越界等，
  不违反 DAG 但与生命周期语义冲突，单独解释）。

矛盾部件（空区间、代复用、悬空引用、DAG 成环等）在 `Validate` 阶段隔离，
实例不会进入引擎。

## 3. 规模数据：不逐页展开

- 所有物理范围都是规范化的半开**区间段列表**（`internal/mpm/ivl`），
  并/交/减都在段上双指针归并，复杂度关于段数而非页数；
- `large-ranges` 实例用 TB 级合成地址（单段长度 2^40）验证段数量恒定，
  测试 `TestLargeRangesStaySegmental` 锁定峰值段数上界；
- 有界引擎 `RunBounded` 分层 BFS，触顶即停并把未探索空间登记为不确定项。

## 4. 独立参考核对

`internal/ref` 是**独立写法**的参考实现：自底向上的理想 BFS、逐页展开
`map[int64]pagePerm`、逐事件从零重放，不调用主引擎的枚举或区间代码。
`Crosscheck` 逐理想比对确定/可能 W∩X 段与异常集合。

参考实现带逐页预算（默认 2^20 页），TB 级实例会被显式拒绝——
这恰好划出两套实现的适用边界：参考直白但昂贵，主引擎符号化可规模化。

## 5. 失效条件变异与实际复核范围

`ref.MutateConfirmCondition` 对单条 confirm 条件做 `remove`/`add`，
对比变异前后的复核范围（理想数、交错数、见证集合、不确定集合），
并对变异后实例再跑一次独立参考核对。条件修改不改变 DAG，因此理想空间
不变，变化只体现在见证/不确定集合上——报告据此说明“实际复核范围”
（哪些前缀的 W^X 结论被改变）。

## 6. 屏障分析

`AnalyzeBarrier` 通过追加顺序边模拟“屏障生效”，重新穷举后对比见证数：

- 弱屏障（只要求 invalidate 先于执行映射）有残余见证；
- 强屏障（要求 confirm 先于执行映射）消除全部确定见证。

屏障只改顺序、不改权限语义，因此残余见证直接说明“排序修复”本身
不足以消除该暴露。

## 7. 包结构

```
internal/mpm/ivl    半开区间段的符号化集合代数（溢出安全）
internal/mpm        类型、校验、生命周期求值、穷举/有界引擎、安全重排、屏障
internal/ref        独立逐页参考、双向核对、条件变异
internal/demo       合成实例库（覆盖题面全部情形）
cmd/mpv             CLI：demo / check / crosscheck / mutate / barrier
examples/           可直接喂给 check 的实例 JSON
```

## 8. CLI 用法

注意 Go 标准 `flag` 在第一个位置参数处停止解析，flag 要写在实例名前。

```
go run ./cmd/mpv demo [名称] [--json] [--bound N]
go run ./cmd/mpv check -f 实例.json [--json] [--bound N]
go run ./cmd/mpv crosscheck -f 实例.json
go run ./cmd/mpv mutate -f 实例.json --confirm C --event E --action remove|add
go run ./cmd/mpv barrier -f 实例.json --id B --edge F:T [--edge F2:T2 ...]
```

## 9. 输入 JSON 形态

```json
{
  "name": "...",
  "pageSize": 4096,
  "aliases": [
    { "id": "a", "lane": 0, "gen": 1, "vlo": 0, "vhi": 2,
      "pbase": 100, "offset": 0 }
  ],
  "events": [
    { "id": "m", "kind": "map", "lane": 0, "alias": "a", "mode": "rw" },
    { "id": "i", "kind": "invalidate", "lane": 0, "alias": "a" },
    { "id": "c", "kind": "confirm", "lane": 0, "alias": "a",
      "require": ["sig"] },
    { "id": "sig", "kind": "barrier", "lane": 2 }
  ],
  "order": [ { "from": "c", "to": "m" } ]
}
```

`mode` 由 `r/w/x/n` 字符组成（如 `rw`、`rx`、`rwx`、`none`）。
