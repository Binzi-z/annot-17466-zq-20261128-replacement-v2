package mpm

// BarrierVerdict 回答“某个保护屏障是否真能消除所有见证”。
type BarrierVerdict struct {
	BarrierID string `json:"barrierId"`
	// AddedEdges 是为了让屏障生效而补充的顺序边（屏障前 -> 屏障后）。
	AddedEdges      []OrderEdge `json:"addedEdges"`
	WitnessesBefore int         `json:"witnessesBefore"`
	WitnessesAfter  int         `json:"witnessesAfter"`
	// EliminatesAll=true 仅当加边后穷举空间内确定见证归零，且未截断。
	EliminatesAll bool      `json:"eliminatesAll"`
	Residual      []Witness `json:"residual,omitempty"`
	Truncated     bool      `json:"truncated"`
	Note          string    `json:"note"`
}

// Clone 深拷贝实例，供屏障/变异分析在不修改原件的前提下做对照实验。
func (in *Instance) Clone() *Instance {
	cp := *in
	cp.Aliases = append([]Alias(nil), in.Aliases...)
	cp.Events = append([]Event(nil), in.Events...)
	cp.Order = append([]OrderEdge(nil), in.Order...)
	for i := range cp.Events {
		if in.Events[i].Require != nil {
			cp.Events[i].Require = append([]string(nil), in.Events[i].Require...)
		}
	}
	return &cp
}

// AnalyzeBarrier 评估屏障事件 barrierID 在给定加边方案下能否消除全部见证。
// beforeEdges/before 取原实例的穷举报告；函数复制实例、追加 edges、重新校验
// 与复核，再对比确定见证数量。注意：屏障只改变顺序约束，不改变权限语义，
// 因而任何残余见证都说明“排序修复”本身不足以消除该 W^X 暴露。
func AnalyzeBarrier(in *Instance, before *Report, barrierID string, edges []OrderEdge, opt Options) (*BarrierVerdict, *Report) {
	v := &BarrierVerdict{BarrierID: barrierID, AddedEdges: edges, WitnessesBefore: len(before.AllWitnesses)}
	mut := in.Clone()
	mut.Order = append(mut.Order, edges...)
	bad, pc := mut.Validate()
	if len(bad) > 0 {
		v.Note = "加边后产生矛盾（例如成环），屏障无法以该方案实施"
		for _, c := range bad {
			v.Note += "；" + c.Part + ":" + c.Reason
		}
		return v, nil
	}
	after := Run(mut, pc, opt)
	v.WitnessesAfter = len(after.AllWitnesses)
	v.Truncated = after.Truncated
	if after.Shortest != nil {
		v.Residual = append(v.Residual, *after.Shortest)
	}
	v.EliminatesAll = v.WitnessesAfter == 0 && !after.Truncated
	switch {
	case v.EliminatesAll:
		v.Note = "屏障配合给定顺序边后，穷举空间内不再出现任何确定的 W∩X 见证"
	case after.Truncated:
		v.Note = "加边后仍有见证或穷举被截断，不能断言屏障消除了所有见证"
	default:
		v.Note = "屏障未能消除全部见证：残余暴露来自屏障顺序无法覆盖的权限组合"
	}
	return v, after
}
