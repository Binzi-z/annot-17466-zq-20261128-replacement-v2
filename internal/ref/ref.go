// Package ref 是复核器的独立参考实现：刻意不调用 mpm 包的引擎代码，
// 用另一套写法（自底向上的理想 BFS + 逐页展开 + map 逐事件重放）复算
// 每个合法前缀的 R/W/X 状态，再与主引擎的符号化结论逐理想、逐页比对。
//
// 参考实现只适用于小实例：物理页被显式展开为 map[int64]permPage，
// 这正是主引擎在规模数据上必须避免的做法，两套实现的适用边界互补。
package ref

import (
	"fmt"
	"sort"

	"example.invalid/securityfixture/internal/mpm"
	"example.invalid/securityfixture/internal/mpm/ivl"
)

type pagePerm struct {
	r, w, x bool
}

type refAlias struct {
	lo, hi int64
	perm   mpm.Perm
	lane   int
	gen    int64
}

type refState struct {
	// 别名下标 -> 生命周期：0 absent / 1 live / 2 pending / 3 dead
	stage []int
	// 别名下标 -> 当前权限（perm 事件可改）
	perm []mpm.Perm
	// 条件不明（confirm 已出现但条件缺事件）的别名集合，用于可能世界
	condUnknown []bool
}

// IdealView 是参考实现对单个理想的复算结果。
type IdealView struct {
	Key        string
	PrefixLen  int
	Pages      map[int64]pagePerm
	DefWX      []ivl.Seg // 逐页结果重新合并出的确定 W∩X 段
	PosWX      []ivl.Seg
	AnomalyIDs []string
}

// Reference 持有一次参考复算的全部理想视图。
type Reference struct {
	Ideals []IdealView
}

// RefPageBudget 是参考实现允许逐页展开的总页数上限。主引擎面向规模数据
// 必须避免逐页展开；参考实现刻意保留这个“昂贵但直白”的真值来源，
// 超出预算直接拒绝，防止对 TB 级合成地址发生灾难性展开。
const RefPageBudget int64 = 1 << 20

// Compute 独立复算实例的全部合法前缀。调用前实例必须通过 mpm.Validate。
func Compute(in *mpm.Instance, pc *mpm.Precomp) (*Reference, error) {
	// 独立解析物理区间（不复用 mpm.evalCtx 的缓存）。
	ras := make([]refAlias, len(in.Aliases))
	var pageBudget int64
	for i, a := range in.Aliases {
		lo, hi, ovf := a.Phys()
		if ovf {
			return nil, fmt.Errorf("别名 %q 物理区间溢出，参考实现拒绝逐页展开", a.ID)
		}
		ras[i] = refAlias{lo: lo, hi: hi, lane: a.Lane, gen: a.Gen}
		pageBudget += hi - lo
		if pageBudget > RefPageBudget {
			return nil, fmt.Errorf("别名 %q 使逐页展开总量超过参考预算 %d 页；该实例只能由符号化主引擎复核", a.ID, RefPageBudget)
		}
	}

	n := pc.N
	indeg0 := make([]int, n)
	for i := range pc.Pred {
		indeg0[i] = len(pc.Pred[i])
	}
	type node struct {
		mask  mpm.Bits
		indeg []int
	}
	root := mpm.NewBits(n)
	queue := []node{{mask: root, indeg: indeg0}}
	seen := map[string]bool{root.Key(): true}

	ref := &Reference{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		view := replay(in, pc, ras, cur.mask)
		ref.Ideals = append(ref.Ideals, view)

		for ev := 0; ev < n; ev++ {
			if cur.mask.Has(ev) || cur.indeg[ev] != 0 {
				continue
			}
			nx := cur.mask.Clone()
			nx.Set(ev)
			if seen[nx.Key()] {
				continue
			}
			seen[nx.Key()] = true
			ind := append([]int(nil), cur.indeg...)
			for _, w := range pc.Succ[ev] {
				ind[w]--
			}
			queue = append(queue, node{mask: nx, indeg: ind})
		}
	}
	sort.Slice(ref.Ideals, func(i, j int) bool {
		if ref.Ideals[i].PrefixLen != ref.Ideals[j].PrefixLen {
			return ref.Ideals[i].PrefixLen < ref.Ideals[j].PrefixLen
		}
		return ref.Ideals[i].Key < ref.Ideals[j].Key
	})
	return ref, nil
}

// replay 对给定理想从零重放全部事件（独立实现，不依赖 mpm.evalCtx）。
func replay(in *mpm.Instance, pc *mpm.Precomp, ras []refAlias, ideal mpm.Bits) IdealView {
	nA := len(in.Aliases)
	st := refState{
		stage:       make([]int, nA),
		perm:        make([]mpm.Perm, nA),
		condUnknown: make([]bool, nA),
	}
	var anomalies []string

	for _, evIdx := range ideal.Slice() {
		ev := in.Events[evIdx]
		ai := pc.AliasIdx[ev.Alias]
		switch ev.Kind {
		case mpm.EvMap:
			p, _ := mpm.ParsePerm(ev.Mode)
			if st.stage[ai] == 1 || st.stage[ai] == 2 {
				anomalies = append(anomalies, ev.ID+":重复映射")
			}
			if st.stage[ai] == 3 {
				anomalies = append(anomalies, ev.ID+":死别名复活")
			}
			st.stage[ai] = 1
			st.perm[ai] = p
			st.condUnknown[ai] = false
		case mpm.EvPerm:
			if st.stage[ai] != 1 && st.stage[ai] != 2 {
				anomalies = append(anomalies, ev.ID+":权限转换越界")
				continue
			}
			p, _ := mpm.ParsePerm(ev.Mode)
			st.perm[ai] = p
		case mpm.EvInvalidate:
			switch st.stage[ai] {
			case 2:
				anomalies = append(anomalies, ev.ID+":失效重报")
			case 3:
				anomalies = append(anomalies, ev.ID+":对死别名校验")
			case 0:
				anomalies = append(anomalies, ev.ID+":失效越界")
			default:
				st.stage[ai] = 2
			}
		case mpm.EvConfirm:
			if st.stage[ai] == 0 {
				anomalies = append(anomalies, ev.ID+":确认越界")
				continue
			}
			if st.stage[ai] == 3 {
				anomalies = append(anomalies, ev.ID+":确认重报")
				continue
			}
			ok := true
			for _, r := range ev.Require {
				if !ideal.Has(pc.EventIdx[r]) {
					ok = false
					break
				}
			}
			if !ok {
				st.condUnknown[ai] = true
				continue
			}
			st.stage[ai] = 3
		}
	}

	// 逐页展开：确定世界只放 stage∈{1,2} 且 condUnknown=false 的别名；
	// 可能世界额外并入 condUnknown=true 的别名。
	defPages := map[int64]pagePerm{}
	posPages := map[int64]pagePerm{}
	for ai := range ras {
		if st.stage[ai] != 1 && st.stage[ai] != 2 {
			continue
		}
		a := ras[ai]
		p := st.perm[ai]
		for page := a.lo; page < a.hi; page++ {
			applyPage(posPages, page, p)
			if !st.condUnknown[ai] {
				applyPage(defPages, page, p)
			}
		}
	}

	return IdealView{
		Key:        ideal.Key(),
		PrefixLen:  ideal.Count(),
		Pages:      posPages,
		DefWX:      pagesToSegments(defPages, true),
		PosWX:      pagesToSegments(posPages, true),
		AnomalyIDs: anomalies,
	}
}

func applyPage(m map[int64]pagePerm, page int64, p mpm.Perm) {
	cur := m[page]
	if p.Has(mpm.R) {
		cur.r = true
	}
	if p.Has(mpm.W) {
		cur.w = true
	}
	if p.Has(mpm.X) {
		cur.x = true
	}
	m[page] = cur
}

// pagesToSegments 把逐页 W∩X 集合重新合并为半开段，便于与符号引擎比较。
func pagesToSegments(m map[int64]pagePerm, requireWX bool) []ivl.Seg {
	var hits []int64
	for page, pp := range m {
		if !requireWX || (pp.w && pp.x) {
			hits = append(hits, page)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i] < hits[j] })
	var segs []ivl.Seg
	for _, p := range hits {
		if len(segs) > 0 && segs[len(segs)-1].Hi == p {
			segs[len(segs)-1].Hi = p + 1
			continue
		}
		segs = append(segs, ivl.Seg{Lo: p, Hi: p + 1})
	}
	return segs
}
