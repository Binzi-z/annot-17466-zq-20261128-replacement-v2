package mpm

import (
	"fmt"
	"sort"
)

// Precomp 保存校验通过后的索引与 DAG 结构，供引擎复用。
type Precomp struct {
	AliasIdx map[string]int // 别名 ID -> 实例内下标
	EventIdx map[string]int // 事件 ID -> 实例内下标

	// N 为事件总数，Pred/Succ 是“同路程序序 + 显式 Order”合并后的 DAG。
	N    int
	Pred [][]int
	Succ [][]int

	// LaneOrder[i] 给出第 i 路上按输入顺序排列的事件下标。
	LaneOrder map[int][]int
	// LaneCount 为路编号上界（编号可稀疏，取 max+1）。
	LaneCount int
}

// Validate 做全部静态语义校验。返回的矛盾列表为空时，实例可交给引擎；
// 非空时调用方应隔离该实例并逐条解释矛盾，不再运行复核。
func (in *Instance) Validate() ([]Contradiction, *Precomp) {
	var bad []Contradiction
	add := func(part, format string, args ...any) {
		bad = append(bad, Contradiction{Part: part, Reason: fmt.Sprintf(format, args...)})
	}

	// ---- 别名表 ----
	aliasIdx := make(map[string]int, len(in.Aliases))
	aliasPhys := make([][2]int64, len(in.Aliases))
	aliasOverflow := make([]bool, len(in.Aliases))
	maxLane := 0
	for i, a := range in.Aliases {
		if a.ID == "" {
			add(fmt.Sprintf("aliases[%d]", i), "别名缺少 id")
		} else if _, dup := aliasIdx[a.ID]; dup {
			add(fmt.Sprintf("alias %q", a.ID), "别名 id 重复")
		} else {
			aliasIdx[a.ID] = i
		}
		if a.VLo >= a.VHi {
			add(fmt.Sprintf("alias %q", a.ID), "虚拟区间必须是非空半开区间 [vlo,vhi)，得到 [%d,%d)", a.VLo, a.VHi)
		}
		lo, hi, ovf := a.Phys()
		aliasPhys[i] = [2]int64{lo, hi}
		aliasOverflow[i] = ovf
		if ovf {
			add(fmt.Sprintf("alias %q", a.ID), "物理基址+偏移+长度发生 int64 溢出，有效范围无法证明")
		}
		if a.Lane > maxLane {
			maxLane = a.Lane
		}
		if a.Gen < 0 {
			add(fmt.Sprintf("alias %q", a.ID), "映射代 gen 不能为负: %d", a.Gen)
		}
	}

	// 同一路上映射代必须严格递增且不得复用（独立映射代语义）。
	type laneGen struct {
		lane int
		gen  int64
	}
	seenGen := make(map[laneGen]string)
	genOrder := make(map[int][]int) // lane -> 别名下标，按输入顺序
	for i, a := range in.Aliases {
		key := laneGen{a.Lane, a.Gen}
		if prev, ok := seenGen[key]; ok {
			add(fmt.Sprintf("alias %q", a.ID), "路 %d 上映射代 %d 被别名 %q 与 %q 复用", a.Lane, a.Gen, prev, a.ID)
		} else {
			seenGen[key] = a.ID
		}
		genOrder[a.Lane] = append(genOrder[a.Lane], i)
	}
	for lane, ids := range genOrder {
		for k := 1; k < len(ids); k++ {
			if in.Aliases[ids[k]].Gen <= in.Aliases[ids[k-1]].Gen {
				add(fmt.Sprintf("alias %q", in.Aliases[ids[k]].ID),
					"路 %d 上映射代必须随输入顺序严格递增: gen %d 未超过 %d",
					lane, in.Aliases[ids[k]].Gen, in.Aliases[ids[k-1]].Gen)
			}
		}
	}

	// ---- 事件表 ----
	n := len(in.Events)
	eventIdx := make(map[string]int, n)
	laneOrder := make(map[int][]int)
	for i, e := range in.Events {
		if e.ID == "" {
			add(fmt.Sprintf("events[%d]", i), "事件缺少 id")
		} else if _, dup := eventIdx[e.ID]; dup {
			add(fmt.Sprintf("event %q", e.ID), "事件 id 重复")
		} else {
			eventIdx[e.ID] = i
		}
		switch e.Kind {
		case EvMap, EvPerm, EvInvalidate, EvConfirm, EvBarrier:
		default:
			add(fmt.Sprintf("event %q", e.ID), "未知事件种类 %q", e.Kind)
		}
		if e.Lane > maxLane {
			maxLane = e.Lane
		}
		laneOrder[e.Lane] = append(laneOrder[e.Lane], i)
	}

	// 事件字段引用完整性与字段搭配。
	for i, e := range in.Events {
		ref := func(id string) bool {
			if id == "" {
				return false
			}
			_, ok := eventIdx[id]
			return ok
		}
		switch e.Kind {
		case EvMap, EvPerm:
			ai, ok := aliasIdx[e.Alias]
			if !ok {
				add(fmt.Sprintf("event %q", e.ID), "引用了不存在的别名 %q", e.Alias)
			} else if in.Aliases[ai].Lane != e.Lane {
				add(fmt.Sprintf("event %q", e.ID), "事件所在路 %d 与别名 %q 的路 %d 不一致", e.Lane, e.Alias, in.Aliases[ai].Lane)
			}
			if _, err := ParsePerm(e.Mode); err != nil {
				add(fmt.Sprintf("event %q", e.ID), "权限串非法: %v", err)
			}
		case EvInvalidate, EvConfirm:
			ai, ok := aliasIdx[e.Alias]
			if !ok {
				add(fmt.Sprintf("event %q", e.ID), "引用了不存在的别名 %q", e.Alias)
			} else if in.Aliases[ai].Lane != e.Lane {
				add(fmt.Sprintf("event %q", e.ID), "事件所在路 %d 与别名 %q 的路 %d 不一致", e.Lane, e.Alias, in.Aliases[ai].Lane)
			}
		}
		if e.Kind == EvConfirm {
			for _, r := range e.Require {
				if !ref(r) {
					add(fmt.Sprintf("event %q", e.ID), "生效条件引用了不存在的事件 %q", r)
				}
			}
		}
		_ = i
	}

	// ---- DAG：程序序 + 显式边，查环 ----
	pred := make([][]int, n)
	succ := make([][]int, n)
	addEdge := func(from, to int) {
		pred[to] = append(pred[to], from)
		succ[from] = append(succ[from], to)
	}
	for _, ids := range laneOrder {
		for k := 1; k < len(ids); k++ {
			addEdge(ids[k-1], ids[k])
		}
	}
	edgeSeen := make(map[[2]int]bool)
	for _, oe := range in.Order {
		f, ok1 := eventIdx[oe.From]
		t, ok2 := eventIdx[oe.To]
		if !ok1 || !ok2 {
			add("order", "顺序边引用了不存在的事件: %q -> %q", oe.From, oe.To)
			continue
		}
		if f == t {
			add("order", "事件 %q 存在自环顺序边", oe.From)
			continue
		}
		key := [2]int{f, t}
		if edgeSeen[key] {
			continue
		}
		edgeSeen[key] = true
		addEdge(f, t)
	}
	// 去重邻接表并保持确定性顺序。
	for i := range pred {
		pred[i] = uniqueSorted(pred[i])
		succ[i] = uniqueSorted(succ[i])
	}
	if cycle := findCycle(n, pred, succ); cycle != nil {
		names := make([]string, len(cycle))
		for k, idx := range cycle {
			names[k] = in.Events[idx].ID
		}
		add("order", "事件先后约束存在环: %v", names)
	}

	if len(bad) > 0 {
		sort.SliceStable(bad, func(i, j int) bool { return bad[i].Part < bad[j].Part })
		return bad, nil
	}
	return nil, &Precomp{
		AliasIdx:  aliasIdx,
		EventIdx:  eventIdx,
		N:         n,
		Pred:      pred,
		Succ:      succ,
		LaneOrder: laneOrder,
		LaneCount: maxLane + 1,
	}
}

func uniqueSorted(xs []int) []int {
	if len(xs) <= 1 {
		return xs
	}
	sort.Ints(xs)
	out := xs[:1]
	for _, x := range xs[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

// findCycle 用 Kahn 剥叶法找环，返回环上的一组节点下标（无环返回 nil）。
func findCycle(n int, pred, succ [][]int) []int {
	indeg := make([]int, n)
	for i := range pred {
		indeg[i] = len(pred[i])
	}
	queue := make([]int, 0, n)
	for i, d := range indeg {
		if d == 0 {
			queue = append(queue, i)
		}
	}
	removed := 0
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		removed++
		for _, w := range succ[v] {
			indeg[w]--
			if indeg[w] == 0 {
				queue = append(queue, w)
			}
		}
	}
	if removed == n {
		return nil
	}
	var cyc []int
	for i, d := range indeg {
		if d > 0 {
			cyc = append(cyc, i)
		}
	}
	return cyc
}
