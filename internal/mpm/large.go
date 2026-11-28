package mpm

// LargeReport 是面向规模数据的有界复核结论。与穷举报告的区别：
//   - 物理范围始终以区间段保存，任何阶段都不逐页展开；
//   - 只保留可达性摘要（理想数、截断与否、最短/最小见证），不保留全部理想；
//   - 触顶即停止，并把未探索空间显式登记为不确定项。
type LargeReport struct {
	Name          string        `json:"name"`
	IdealsVisited int           `json:"idealsVisited"`
	Bound         int           `json:"bound"`
	Truncated     bool          `json:"truncated"`
	Shortest      *Witness      `json:"shortest,omitempty"`
	Smallest      *Witness      `json:"smallest,omitempty"`
	Uncertain     []Uncertainty `json:"uncertain"`
	Anomalies     []Anomaly     `json:"anomalies"`
	// RangeCount 是求值过程中单个理想内物理段数量的峰值，用于证明没有逐页展开。
	RangeCount int `json:"rangeCount"`
}

type bfsNode struct {
	ideal Bits
	indeg []int
}

// RunBounded 以分层 BFS（按前缀长度）在理想格上搜索，bound 限制访问的
// 不同理想数。BFS 保证首个出现见证的层即最短前缀层；该层全部理想都
// 参与“最小物理段”比较，随后停止扩展。
func RunBounded(in *Instance, pc *Precomp, bound int) *LargeReport {
	rep := &LargeReport{Name: in.Name, Bound: bound}
	ctx := newEvalCtx(in, pc)
	uncSeen, anomSeen := map[string]Uncertainty{}, map[string]Anomaly{}

	indeg0 := make([]int, pc.N)
	for i := range pc.Pred {
		indeg0[i] = len(pc.Pred[i])
	}
	root := NewBits(pc.N)
	current := []bfsNode{{ideal: root, indeg: indeg0}}
	visited := map[string]bool{root.Key(): true}
	rangeCount := 0

	for len(current) > 0 {
		var next []bfsNode
		witnessAtLevel := false
		for li := 0; li < len(current); li++ {
			node := current[li]
			if bound > 0 && rep.IdealsVisited >= bound {
				rep.Truncated = true
				break
			}
			rep.IdealsVisited++

			res := ctx.Eval(node.ideal)
			if n := len(res.Status.Read.Segs) + len(res.Status.Write.Segs) + len(res.Status.Execute.Segs); n > rangeCount {
				rangeCount = n
			}
			for _, u := range res.Uncertain {
				if _, ok := uncSeen[u.Key]; !ok {
					uncSeen[u.Key] = u
					rep.Uncertain = append(rep.Uncertain, u)
				}
			}
			for _, a := range res.Anomalies {
				k := a.EventID + "|" + a.Kind
				if _, ok := anomSeen[k]; !ok {
					anomSeen[k] = a
					rep.Anomalies = append(rep.Anomalies, a)
				}
			}
			prefixNames := eventNamesOf(in, node.ideal.Slice())
			if !res.DefOverlap.Empty() {
				witnessAtLevel = true
				for _, sg := range res.DefOverlap.Segs {
					w := Witness{IdealKey: node.ideal.Key(), PrefixLen: node.ideal.Count(), Prefix: prefixNames, Seg: sg, Definite: true}
					if rep.Shortest == nil {
						cp := w
						rep.Shortest = &cp
					}
					if rep.Smallest == nil || segLess(w.Seg, rep.Smallest.Seg) {
						cp := w
						rep.Smallest = &cp
					}
				}
			}

			// 同层已经出现见证时，仍处理完本层全部节点（找最小段），但不再扩展。
			if witnessAtLevel {
				continue
			}
			for ev := 0; ev < pc.N; ev++ {
				if node.ideal.Has(ev) || node.indeg[ev] != 0 {
					continue
				}
				nxt := node.ideal.Clone()
				nxt.Set(ev)
				key := nxt.Key()
				if visited[key] {
					continue
				}
				visited[key] = true
				indeg2 := append([]int(nil), node.indeg...)
				for _, w := range pc.Succ[ev] {
					indeg2[w]--
				}
				next = append(next, bfsNode{ideal: nxt, indeg: indeg2})
			}
		}
		if witnessAtLevel || rep.Truncated {
			break
		}
		current = next
	}
	rep.RangeCount = rangeCount
	if rep.Truncated {
		rep.Uncertain = append(rep.Uncertain, Uncertainty{
			Key:    "large:truncated",
			Kind:   "有界搜索截断",
			Detail: "访问理想数达到 bound，未探索理想中的更短见证/更小物理段无法排除",
		})
	}
	return rep
}

func eventNamesOf(in *Instance, idxs []int) []string {
	out := make([]string, len(idxs))
	for i, x := range idxs {
		out[i] = in.Events[x].ID
	}
	return out
}
