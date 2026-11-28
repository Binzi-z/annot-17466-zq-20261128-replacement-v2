package mpm

// findSafeLinear 搜索两级“保持互斥”的合法交错：
//
//   - 严格安全（Safe）：每个前缀的确定 W∩X 与可能 W∩X 都为空，
//     即连依赖未确认条件的可能暴露都不允许；
//   - 仅确定世界安全（SafeDefiniteOnly）：每个前缀确定 W∩X 为空，
//     但至少一个前缀仍残留可能世界 W∩X（已在不确定项中登记）。
//
// 搜索采用带回溯的 DFS，按理想记忆化剪枝（同一理想的安全性与到达路径无关）。
// 穷举完成仍未找到时，对应 SafeExhaustive* 为 true 且指针为 nil，
// 可断言不存在；整体复核被 MaxIdeals 截断时不做不存在性断言。
func (e *engine) findSafeLinear() {
	n := e.pc.N
	indeg0 := make([]int, n)
	for i := range e.pc.Pred {
		indeg0[i] = len(e.pc.Pred[i])
	}
	root := NewBits(n)

	if e.rep.Truncated {
		// 主复核不完备，安全重排搜索同样不具备完备性。
		e.rep.SafeExhaustive = false
		e.rep.SafeDefiniteExhaustive = false
		return
	}

	// strict：要求 PosOverlap 也为空。
	if order, ok := e.safeDFS(root, indeg0, true); ok {
		e.rep.Safe = &SafeLinear{Order: e.namesOf(order)}
	}
	e.rep.SafeExhaustive = true

	// 确定世界档：要求 DefOverlap 为空。
	if e.rep.Safe != nil {
		// 严格安全必然也是确定世界安全，直接复用，避免重复搜索。
		e.rep.SafeDefiniteOnly = nil
		e.rep.SafeDefiniteExhaustive = true
		return
	}
	if order, ok := e.safeDFS(root, indeg0, false); ok {
		e.rep.SafeDefiniteOnly = &SafeLinear{Order: e.namesOf(order)}
	}
	e.rep.SafeDefiniteExhaustive = true
}

// safeDFS 在理想格上搜索一条每个前缀都满足互斥判据的线性化。
// strict=true 时判据为可能 W∩X 为空，否则为确定 W∩X 为空。
func (e *engine) safeDFS(root Bits, indeg0 []int, strict bool) ([]int, bool) {
	dead := map[string]bool{}
	var order []int

	var dfs func(ideal Bits, indeg []int) bool
	dfs = func(ideal Bits, indeg []int) bool {
		if ideal.Count() == e.pc.N {
			return true
		}
		var ready []int
		for i := 0; i < e.pc.N; i++ {
			if !ideal.Has(i) && indeg[i] == 0 {
				ready = append(ready, i)
			}
		}
		for _, ev := range ready {
			nxt := ideal.Clone()
			nxt.Set(ev)
			key := nxt.Key()
			if dead[key] {
				continue
			}
			res := e.ctx.Eval(nxt)
			violates := !res.DefOverlap.Empty()
			if strict {
				violates = !res.PosOverlap.Empty()
			}
			if violates {
				dead[key] = true
				continue
			}
			indeg2 := append([]int(nil), indeg...)
			for _, w := range e.pc.Succ[ev] {
				indeg2[w]--
			}
			order = append(order, ev)
			if dfs(nxt, indeg2) {
				return true
			}
			order = order[:len(order)-1]
		}
		return false
	}

	if dfs(root, indeg0) {
		return order, true
	}
	return nil, false
}

func (e *engine) namesOf(idxs []int) []string {
	out := make([]string, len(idxs))
	for i, x := range idxs {
		out[i] = e.in.Events[x].ID
	}
	return out
}
