package mpm

import (
	"sort"

	"example.invalid/securityfixture/internal/mpm/ivl"
)

// Options 控制引擎的穷举规模与见证选择。
type Options struct {
	// MaxIdeals 限制访问的不同 order ideal 数量；0 表示无限制。
	// 触顶时报告 Truncated，并把未复核空间保留为不确定。
	MaxIdeals int
}

// SafeLinear 是一条每个前缀都满足 W^X 的合法交错（保持互斥的重排）。
type SafeLinear struct {
	Order []string `json:"order"`
}

// Report 是一次复核的完整结论。
type Report struct {
	Name string `json:"name"`

	IdealCount    int  `json:"idealCount"`
	LinearCount   int  `json:"linearCount"`
	Interleavings int  `json:"interleavings"`
	MaxIdeals     int  `json:"maxIdeals"`
	Truncated     bool `json:"truncated"`

	// Shortest 是写执行同时存在的最短前缀见证（Definite 优先，其次前缀长度）。
	Shortest *Witness `json:"shortest,omitempty"`
	// Smallest 是按物理页段长度最小的见证；同长取下界最小。
	Smallest *Witness `json:"smallest,omitempty"`
	// AllWitnesses 保留全部确定见证（可能见证单独汇总到 Uncertain）。
	AllWitnesses []Witness `json:"allWitnesses"`

	Uncertain []Uncertainty `json:"uncertain"`
	Anomalies []Anomaly     `json:"anomalies"`

	Safe *SafeLinear `json:"safe,omitempty"`
	// SafeExhaustive=false 表示在理想数上限内未找到严格安全重排，
	// 不能断言“不存在安全重排”。
	SafeExhaustive bool `json:"safeExhaustive"`
	// SafeDefiniteOnly 是仅保证确定世界 W^X 的重排；可能世界仍可能有暴露。
	// 仅当严格安全重排不存在时才填充。
	SafeDefiniteOnly *SafeLinear `json:"safeDefiniteOnly,omitempty"`
	// SafeDefiniteExhaustive 标注确定世界档的不存在性结论是否完备。
	SafeDefiniteExhaustive bool `json:"safeDefiniteExhaustive"`
}

type engine struct {
	in  *Instance
	pc  *Precomp
	ctx *evalCtx
	opt Options
	rep *Report
	// 全局去重：不确定项与异常按 key 合并。
	uncSeen  map[string]Uncertainty
	anomSeen map[string]Anomaly
	visited  map[string]bool
}

// Run 在已通过 Validate 的实例上执行穷举复核。
func Run(in *Instance, pc *Precomp, opt Options) *Report {
	e := &engine{
		in:       in,
		pc:       pc,
		ctx:      newEvalCtx(in, pc),
		opt:      opt,
		rep:      &Report{Name: in.Name, MaxIdeals: opt.MaxIdeals},
		uncSeen:  map[string]Uncertainty{},
		anomSeen: map[string]Anomaly{},
	}
	indeg0 := make([]int, pc.N)
	for i := range pc.Pred {
		indeg0[i] = len(pc.Pred[i])
	}
	root := NewBits(pc.N)
	e.visited = map[string]bool{}
	e.dfs(root, indeg0, nil)
	e.finalize()
	return e.rep
}

// visited 记录已求值的理想，避免同一 ideal 经不同交错被重复统计。
// interCount 统计访问过的合法线性化（线性扩展）条数。
func (e *engine) dfs(ideal Bits, indeg []int, linear []int) {
	if e.opt.MaxIdeals > 0 && e.rep.IdealCount >= e.opt.MaxIdeals && !e.visited[ideal.Key()] {
		e.rep.Truncated = true
		return
	}
	if !e.visited[ideal.Key()] {
		e.visited[ideal.Key()] = true
		e.rep.IdealCount++
		res := e.ctx.Eval(ideal)
		e.absorb(res, linear)
	}

	// 可选下一批事件：所有前驱均在理想中的事件，按下标升序保证确定性。
	var ready []int
	for i := 0; i < e.pc.N; i++ {
		if !ideal.Has(i) && indeg[i] == 0 {
			ready = append(ready, i)
		}
	}
	if len(ready) == 0 {
		e.rep.LinearCount++
		return
	}
	for _, ev := range ready {
		nxt := ideal.Clone()
		nxt.Set(ev)
		indeg2 := append([]int(nil), indeg...)
		for _, w := range e.pc.Succ[ev] {
			indeg2[w]--
		}
		e.dfs(nxt, indeg2, append(append([]int(nil), linear...), ev))
	}
}

func (e *engine) absorb(res EvalResult, linear []int) {
	for _, u := range res.Uncertain {
		if _, ok := e.uncSeen[u.Key]; !ok {
			e.uncSeen[u.Key] = u
			e.rep.Uncertain = append(e.rep.Uncertain, u)
		}
	}
	for _, a := range res.Anomalies {
		k := a.EventID + "|" + a.Kind
		if _, ok := e.anomSeen[k]; !ok {
			e.anomSeen[k] = a
			e.rep.Anomalies = append(e.rep.Anomalies, a)
		}
	}
	prefixNames := e.eventNames(res.Ideal.Slice())
	hint := e.eventNames(linear)
	for _, sg := range res.DefOverlap.Segs {
		w := Witness{
			IdealKey:   res.Ideal.Key(),
			PrefixLen:  res.Ideal.Count(),
			Prefix:     prefixNames,
			Seg:        sg,
			Definite:   true,
			LinearHint: hint,
		}
		e.rep.AllWitnesses = append(e.rep.AllWitnesses, w)
		e.consider(w)
	}
}

func (e *engine) eventNames(idxs []int) []string {
	out := make([]string, len(idxs))
	for i, x := range idxs {
		out[i] = e.in.Events[x].ID
	}
	return out
}

// consider 更新最短前缀见证与最小物理段见证。
func (e *engine) consider(w Witness) {
	if e.rep.Shortest == nil || w.PrefixLen < e.rep.Shortest.PrefixLen ||
		(w.PrefixLen == e.rep.Shortest.PrefixLen && segLess(w.Seg, e.rep.Shortest.Seg)) {
		cp := w
		e.rep.Shortest = &cp
	}
	if e.rep.Smallest == nil || segLess(w.Seg, e.rep.Smallest.Seg) {
		cp := w
		e.rep.Smallest = &cp
	}
}

// segLess 先比段长（最小物理页段），同长比下界，再比上界，保证全序。
func segLess(a, b ivl.Seg) bool {
	la, lb := a.Hi-a.Lo, b.Hi-b.Lo
	if la != lb {
		return la < lb
	}
	if a.Lo != b.Lo {
		return a.Lo < b.Lo
	}
	return a.Hi < b.Hi
}

func (e *engine) finalize() {
	sort.SliceStable(e.rep.AllWitnesses, func(i, j int) bool {
		a, b := e.rep.AllWitnesses[i], e.rep.AllWitnesses[j]
		if a.PrefixLen != b.PrefixLen {
			return a.PrefixLen < b.PrefixLen
		}
		return segLess(a.Seg, b.Seg)
	})
	sort.SliceStable(e.rep.Uncertain, func(i, j int) bool { return e.rep.Uncertain[i].Key < e.rep.Uncertain[j].Key })
	sort.SliceStable(e.rep.Anomalies, func(i, j int) bool {
		if e.rep.Anomalies[i].EventID != e.rep.Anomalies[j].EventID {
			return e.rep.Anomalies[i].EventID < e.rep.Anomalies[j].EventID
		}
		return e.rep.Anomalies[i].Kind < e.rep.Anomalies[j].Kind
	})
	e.rep.Interleavings = e.rep.LinearCount

	// 截断时把“未复核理想空间”登记为不确定项。
	if e.rep.Truncated {
		e.rep.Uncertain = append(e.rep.Uncertain, Uncertainty{
			Key:    "engine:truncated",
			Kind:   "穷举截断",
			Detail: "合法前缀数量超过 MaxIdeals，剩余理想未求值，不能据此断言不存在更短/更小的见证或安全重排",
		})
	}
	e.findSafeLinear()
}
