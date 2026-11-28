package main

import (
	"fmt"

	"example.invalid/securityfixture/internal/demo"
	"example.invalid/securityfixture/internal/mpm"
	"example.invalid/securityfixture/internal/ref"
)

func segName(s struct{ Lo, Hi int64 }) string {
	return fmt.Sprintf("[%d,%d)", s.Lo, s.Hi)
}

func printReport(name string, in *mpm.Instance, rep *mpm.Report) {
	fmt.Printf("实例 %s — %s\n", name, in.Name)
	fmt.Printf("合法前缀(order ideal): %d 个；合法线性化(交错): %d 条\n", rep.IdealCount, rep.Interleavings)
	if rep.Truncated {
		fmt.Printf("注意：穷举在 MaxIdeals=%d 处截断，结论不完备（见不确定项）。\n", rep.MaxIdeals)
	}
	if rep.Shortest != nil {
		w := rep.Shortest
		fmt.Printf("最短违规前缀: 长度 %d，物理段 %s，确定=%v\n  前缀=%v\n",
			w.PrefixLen, segName(w.Seg), w.Definite, w.Prefix)
	} else {
		fmt.Println("最短违规前缀: 无确定见证（若存在只能在不确定项中以“可能”出现）")
	}
	if rep.Smallest != nil {
		w := rep.Smallest
		fmt.Printf("最小物理页段: 长度 %d 页，段 %s，前缀长度 %d\n",
			w.Seg.Hi-w.Seg.Lo, segName(w.Seg), w.PrefixLen)
	}
	fmt.Printf("确定 W∩X 见证总数: %d\n", len(rep.AllWitnesses))
	switch {
	case rep.Safe != nil:
		fmt.Printf("严格安全重排（每个前缀连“可能 W∩X”都不存在）:\n  %v\n", rep.Safe.Order)
	case rep.SafeExhaustive:
		fmt.Println("严格安全重排: 不存在（穷举已证明每条合法交错都有前缀残留确定或可能的 W∩X）")
	default:
		fmt.Println("严格安全重排: 截断前未找到，不能断言不存在")
	}
	if rep.SafeDefiniteOnly != nil {
		fmt.Printf("仅确定世界安全的重排（确定 W∩X 恒空，但中途有“可能 W∩X”，见不确定项）:\n  %v\n", rep.SafeDefiniteOnly.Order)
	} else if rep.Safe == nil && rep.SafeDefiniteExhaustive {
		fmt.Println("仅确定世界安全的重排: 也不存在（每条交错都有确定 W∩X 前缀）")
	}
	if len(rep.Uncertain) > 0 {
		fmt.Printf("不确定项 %d 条（保留，不默认放行）:\n", len(rep.Uncertain))
		for _, u := range rep.Uncertain {
			fmt.Printf("  - [%s] %s\n", u.Kind, u.Detail)
		}
	}
	if len(rep.Anomalies) > 0 {
		fmt.Printf("异常部件 %d 条（不违反 DAG，但与生命周期语义冲突）:\n", len(rep.Anomalies))
		for _, a := range rep.Anomalies {
			fmt.Printf("  - 事件 %s [%s] %s\n", a.EventID, a.Kind, a.Detail)
		}
	}
}

func printBounded(lr *mpm.LargeReport) {
	fmt.Printf("有界大规模复核: 访问理想 %d（上限 %d），截断=%v，峰值物理段数 %d（未逐页展开）\n",
		lr.IdealsVisited, lr.Bound, lr.Truncated, lr.RangeCount)
	if lr.Shortest != nil {
		fmt.Printf("  BFS 最短违规前缀长度 %d，最小段 %s\n",
			lr.Shortest.PrefixLen, segName(lr.Smallest.Seg))
	}
}

func printBarrier(v *mpm.BarrierVerdict) {
	fmt.Printf("屏障 %q 分析：加边 %v\n", v.BarrierID, v.AddedEdges)
	fmt.Printf("  加边前确定见证 %d -> 加边后 %d；截断=%v\n", v.WitnessesBefore, v.WitnessesAfter, v.Truncated)
	fmt.Printf("  是否消除所有见证: %v\n", v.EliminatesAll)
	for _, w := range v.Residual {
		fmt.Printf("  残余见证: 前缀长度 %d 段 %s 前缀=%v\n", w.PrefixLen, segName(w.Seg), w.Prefix)
	}
	fmt.Println("  说明:", v.Note)
}

func printMutation(d *ref.MutationDiff) {
	fmt.Printf("失效条件变异: confirm=%s 动作=%s 条件事件=%s\n",
		d.Mutation.ConfirmID, d.Mutation.Action, d.Mutation.EventID)
	fmt.Printf("  复核范围 前: 理想 %d / 交错 %d；后: 理想 %d / 交错 %d\n",
		d.Before.IdealCount, d.Before.Interleavings, d.After.IdealCount, d.After.Interleavings)
	fmt.Printf("  新增见证 %d 条，消失见证 %d 条\n", len(d.AddedWitness), len(d.RemovedWitness))
	for _, k := range d.AddedWitness {
		fmt.Println("    +", k)
	}
	for _, k := range d.RemovedWitness {
		fmt.Println("    -", k)
	}
	fmt.Printf("  新增不确定 %d，消失不确定 %d；参考核对分歧 %d\n",
		len(d.AddedUncertain), len(d.RemovedUncertain), len(d.RefMismatches))
	for _, m := range d.RefMismatches {
		fmt.Println("    参考分歧:", m.Kind, m.Detail)
	}
	fmt.Println("  结论:", d.Note)
}

func reportContradictionDemo() {
	in := demo.Contradiction()
	bad, pc := in.Validate()
	fmt.Printf("矛盾实例 %q：校验返回 %d 个矛盾部件（pc=%v，预期为 nil）\n", in.Name, len(bad), pc)
	for _, c := range bad {
		fmt.Printf("  - [%s] %s\n", c.Part, c.Reason)
	}
}

func reportBarrierDemo() {
	in := demo.BarrierPair()
	bad, pc := in.Validate()
	if len(bad) != 0 {
		fmt.Println("屏障演示实例存在矛盾:", bad)
		return
	}
	before := mpm.Run(in, pc, mpm.Options{})
	weak, strong := demo.BarrierEdges()
	wv, _ := mpm.AnalyzeBarrier(in, before, "weak-barrier", weak, mpm.Options{})
	sv, _ := mpm.AnalyzeBarrier(in, before, "strong-barrier", strong, mpm.Options{})
	fmt.Println("屏障有效性对照（同一份 W^X 冲突）：")
	printBarrier(wv)
	printBarrier(sv)
}

func reportMutationDemo() {
	in := demo.TwoLaneExposure()
	diff, err := ref.MutateConfirmCondition(in, ref.Mutation{
		ConfirmID: "c-w", Action: "remove", EventID: "ext-sync",
	}, mpm.Options{})
	if err != nil {
		fmt.Println("变异演示失败:", err)
		return
	}
	printMutation(diff)
}
