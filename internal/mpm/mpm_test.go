package mpm_test

import (
	"testing"

	"example.invalid/securityfixture/internal/demo"
	"example.invalid/securityfixture/internal/mpm"
	"example.invalid/securityfixture/internal/mpm/ivl"
)

func runDemo(t *testing.T, name string) (*mpm.Instance, *mpm.Precomp, *mpm.Report) {
	t.Helper()
	in := demo.Catalog()[name]
	bad, pc := in.Validate()
	if len(bad) != 0 {
		t.Fatalf("实例 %s 不应有矛盾: %v", name, bad)
	}
	return in, pc, mpm.Run(in, pc, mpm.Options{})
}

func TestTwoLaneExposure(t *testing.T) {
	_, _, rep := runDemo(t, "two-lane-exposure")
	if rep.Shortest == nil || rep.Shortest.PrefixLen != 2 {
		t.Fatalf("最短违规前缀长度应为 2: %+v", rep.Shortest)
	}
	if rep.Shortest.Seg != (ivl.Seg{Lo: 100, Hi: 101}) {
		t.Fatalf("最小暴露页应为 [100,101): %v", rep.Shortest.Seg)
	}
	// 必须存在不确定项：ext-sync 不到位时旧写别名无法证明已拆除。
	found := false
	for _, u := range rep.Uncertain {
		if u.Kind == "可能的WX共存" {
			found = true
		}
	}
	if !found {
		t.Fatal("外部条件未到位的可能 W∩X 应保留为不确定项")
	}
	if rep.Safe == nil || len(rep.Safe.Order) != 6 {
		t.Fatalf("应存在覆盖全部事件的严格安全重排: %+v", rep.Safe)
	}
	if rep.SafeDefiniteOnly != nil {
		t.Fatal("存在严格安全重排时不应再单列确定世界档")
	}
}

func TestHalfOpenBoundary(t *testing.T) {
	_, _, rep := runDemo(t, "half-open-boundary")
	// 相邻 [400,410) 与 [410,420) 不互斥；唯一见证来自跨边界别名 [409,411)，
	// 与写段在 [409,410) 上重叠，恰好 1 页。
	if len(rep.AllWitnesses) != 1 {
		t.Fatalf("半开边界场景应只有 1 个确定见证, got %d", len(rep.AllWitnesses))
	}
	w := rep.AllWitnesses[0]
	if w.Seg != (ivl.Seg{Lo: 409, Hi: 410}) {
		t.Fatalf("最小物理页段应为 [409,410): %v", w.Seg)
	}
	if !rep.SafeExhaustive || rep.Safe != nil {
		t.Fatal("三个 map 无顺序约束且必然冲突，应证明严格安全重排不存在")
	}
	if !rep.SafeDefiniteExhaustive || rep.SafeDefiniteOnly != nil {
		t.Fatal("每条交错都有确定违规，确定世界档重排也应被证明不存在")
	}
}

func TestInvalidReplayAnomalies(t *testing.T) {
	_, _, rep := runDemo(t, "invalid-replay")
	kinds := map[string]bool{}
	for _, a := range rep.Anomalies {
		kinds[a.EventID+"/"+a.Kind] = true
	}
	if !kinds["i2/失效重报"] || !kinds["c2/确认重报"] {
		t.Fatalf("失效重报/确认重报未被识别: %v", kinds)
	}
	if len(rep.AllWitnesses) != 0 {
		t.Fatal("单别名 rw 权限不应产生 W∩X 见证")
	}
	// 单路全序 => 只有 1 条线性化、6 个理想。
	if rep.Interleavings != 1 || rep.IdealCount != 6 {
		t.Fatalf("单路全序统计错误: ideals=%d interleavings=%d", rep.IdealCount, rep.Interleavings)
	}
}

func TestExternalConfirm(t *testing.T) {
	_, _, rep := runDemo(t, "external-confirm")
	if len(rep.AllWitnesses) == 0 {
		t.Fatal("外部条件实例仍应有确定见证（两个 map 独立即可共存）")
	}
	hasUnreachable := false
	for _, u := range rep.Uncertain {
		if u.Kind == "生效条件不可达" || u.Kind == "可能的WX共存" {
			hasUnreachable = true
		}
	}
	if !hasUnreachable {
		t.Fatalf("外部 confirm 条件应产生不确定项: %+v", rep.Uncertain)
	}
}

func TestMultiLevelGenerations(t *testing.T) {
	_, _, rep := runDemo(t, "multi-level-alias")
	if rep.Shortest == nil || rep.Shortest.Seg.Lo != 202 {
		t.Fatalf("多级别名重叠应落在物理 [202,...): %+v", rep.Shortest)
	}
}

func TestBarrierWeakAndStrong(t *testing.T) {
	in := demo.BarrierPair()
	_, pc := in.Validate()
	before := mpm.Run(in, pc, mpm.Options{})
	if len(before.AllWitnesses) == 0 {
		t.Fatal("屏障实例本身应有违规见证")
	}
	weak, strong := demo.BarrierEdges()
	wv, _ := mpm.AnalyzeBarrier(in, before, "weak", weak, mpm.Options{})
	sv, _ := mpm.AnalyzeBarrier(in, before, "strong", strong, mpm.Options{})
	if wv.EliminatesAll || wv.WitnessesAfter == 0 {
		t.Fatal("弱屏障（仅 invalidate 后放行）不应消除全部见证")
	}
	if !sv.EliminatesAll || sv.WitnessesAfter != 0 {
		t.Fatalf("强屏障（confirm 后放行）应消除全部见证: %+v", sv)
	}
}

func TestContradictionsIsolated(t *testing.T) {
	in := demo.Contradiction()
	bad, pc := in.Validate()
	if len(bad) < 3 {
		t.Fatalf("矛盾实例至少应报告 3 个矛盾部件: %v", bad)
	}
	if pc != nil {
		t.Fatal("含矛盾实例不得返回 Precomp，引擎不得运行")
	}
}

func TestValidationRules(t *testing.T) {
	base := demo.TwoLaneExposure()
	// 映射代复用。
	mut := base.Clone()
	mut.Aliases[1].Gen = mut.Aliases[0].Gen
	if bad, _ := mut.Validate(); len(bad) == 0 {
		t.Fatal("同路映射代复用必须判矛盾")
	}
	// 未知事件引用。
	mut = base.Clone()
	mut.Events[0].Alias = "ghost"
	if bad, _ := mut.Validate(); len(bad) == 0 {
		t.Fatal("悬空别名引用必须判矛盾")
	}
	// 未知权限串。
	mut = base.Clone()
	mut.Events[0].Mode = "q"
	if bad, _ := mut.Validate(); len(bad) == 0 {
		t.Fatal("非法权限串必须判矛盾")
	}
	// 自环顺序边。
	mut = base.Clone()
	mut.Order = []mpm.OrderEdge{{From: "m-w", To: "m-w"}}
	if bad, _ := mut.Validate(); len(bad) == 0 {
		t.Fatal("自环边必须判矛盾")
	}
}

func TestBitsKeyRoundTrip(t *testing.T) {
	b := mpm.NewBits(130)
	b.Set(0)
	b.Set(65)
	b.Set(129)
	back := mpm.IdealFromKey(&mpm.Precomp{N: 130}, b.Key())
	if !back.Equal(b) {
		t.Fatal("Bits key 往返不一致")
	}
	if back.Count() != 3 {
		t.Fatalf("置位数错误: %d", back.Count())
	}
}

func TestPhysicalNotVirtual(t *testing.T) {
	// 虚拟窗口完全不相交，但物理段重叠：必须仍判 W^X 违规。
	in := &mpm.Instance{
		Name: "物理重叠、虚拟不相交",
		Aliases: []mpm.Alias{
			{ID: "w", Lane: 0, Gen: 1, VLo: 0, VHi: 4, PBase: 8, Offset: 3},      // 物理 [11,15)
			{ID: "x", Lane: 1, Gen: 1, VLo: 900, VHi: 902, PBase: 11, Offset: 0}, // 物理 [11,13)
		},
		Events: []mpm.Event{
			{ID: "mw", Kind: mpm.EvMap, Lane: 0, Alias: "w", Mode: "rw"},
			{ID: "mx", Kind: mpm.EvMap, Lane: 1, Alias: "x", Mode: "rx"},
		},
	}
	bad, pc := in.Validate()
	if len(bad) != 0 {
		t.Fatal(bad)
	}
	rep := mpm.Run(in, pc, mpm.Options{})
	if rep.Shortest == nil || rep.Shortest.Seg != (ivl.Seg{Lo: 11, Hi: 13}) {
		t.Fatalf("必须按物理页而非虚拟窗口判定: %+v", rep.Shortest)
	}
}

func TestTruncationMarkedUncertain(t *testing.T) {
	in, pc, _ := runDemo(t, "two-lane-exposure")
	rep := mpm.Run(in, pc, mpm.Options{MaxIdeals: 3})
	if !rep.Truncated {
		t.Fatal("MaxIdeals 触顶必须标记截断")
	}
	found := false
	for _, u := range rep.Uncertain {
		if u.Kind == "穷举截断" {
			found = true
		}
	}
	if !found {
		t.Fatal("截断必须保留为不确定项")
	}
	if rep.SafeExhaustive || rep.SafeDefiniteExhaustive {
		t.Fatal("截断时不得对任何一档安全重排做不存在性断言")
	}
}

func TestSafeLinearTwoTiers(t *testing.T) {
	// large-ranges 的 confirm 条件在别路，严格安全重排不可能存在
	// （执行映射提交时旧写别名要么在效要么条件不明），但确定世界档存在。
	in := demo.LargeRanges()
	_, pc := in.Validate()
	rep := mpm.Run(in, pc, mpm.Options{})
	if !rep.SafeExhaustive || rep.Safe != nil {
		t.Fatalf("large-ranges 应证明严格安全重排不存在: %+v", rep.Safe)
	}
	if rep.SafeDefiniteOnly == nil || len(rep.SafeDefiniteOnly.Order) != len(in.Events) {
		t.Fatalf("large-ranges 应存在覆盖全部事件的确定世界档重排: %+v", rep.SafeDefiniteOnly)
	}
	if len(rep.Uncertain) == 0 {
		t.Fatal("确定世界档重排残留的可能 W∩X 必须同时出现在不确定项中")
	}
}
