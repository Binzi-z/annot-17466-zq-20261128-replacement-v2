package ref

import (
	"testing"

	"example.invalid/securityfixture/internal/demo"
	"example.invalid/securityfixture/internal/mpm"
)

func TestCrosscheckAllSmallDemos(t *testing.T) {
	for name, in := range demo.Catalog() {
		if name == "large-ranges" {
			continue // 超过逐页预算，由 TestLargeRejectsPageExpansion 单独覆盖
		}
		bad, pc := in.Validate()
		if len(bad) != 0 {
			continue
		}
		res, err := Crosscheck(in, pc, mpm.Options{})
		if err != nil {
			t.Fatalf("%s: 参考核对出错: %v", name, err)
		}
		if len(res.Mismatches) != 0 {
			t.Fatalf("%s: 主引擎与独立参考存在分歧: %+v", name, res.Mismatches)
		}
		if res.MainIdeals != res.RefIdeals || res.MainIdeals == 0 {
			t.Fatalf("%s: 理想数不一致或为空: %d vs %d", name, res.MainIdeals, res.RefIdeals)
		}
	}
}

func TestLargeRejectsPageExpansion(t *testing.T) {
	in := demo.LargeRanges()
	_, pc := in.Validate()
	if _, err := Compute(in, pc); err == nil {
		t.Fatal("TB 级实例必须被参考实现的逐页预算拒绝，防止灾难性展开")
	}
}

func TestMutationRemovesCondition(t *testing.T) {
	in := demo.TwoLaneExposure()
	// 删除 ext-sync 条件：confirm 变为无条件，可能世界收敛，
	// 不确定项应消失，且参考核对在变异后实例上仍然零分歧。
	diff, err := MutateConfirmCondition(in, Mutation{
		ConfirmID: "c-w", Action: "remove", EventID: "ext-sync",
	}, mpm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if diff.Before.IdealCount != diff.After.IdealCount {
		t.Fatalf("条件修改不改变理想空间: %d vs %d", diff.Before.IdealCount, diff.After.IdealCount)
	}
	if len(diff.RemovedUncertain) == 0 {
		t.Fatalf("放松为无条件 confirm 应消除至少一条不确定项: %+v", diff)
	}
	if len(diff.RefMismatches) != 0 {
		t.Fatalf("变异后实例参考核对不应有分歧: %+v", diff.RefMismatches)
	}
}

func TestMutationTightensCondition(t *testing.T) {
	// 构造：无条件 confirm 已在 lane0，另加一个与它互不可达的独立路事件，
	// 把该事件加入生效条件后，存在“confirm 已提交但条件未到位”的理想，
	// 旧别名拆除被拖延，可能世界扩大并产生新的不确定项。
	in := &mpm.Instance{
		Name: "变异收紧：独立路条件",
		Aliases: []mpm.Alias{
			{ID: "w", Lane: 0, Gen: 1, VLo: 0, VHi: 2, PBase: 500, Offset: 0},
			{ID: "x", Lane: 1, Gen: 1, VLo: 0, VHi: 2, PBase: 500, Offset: 0},
		},
		Events: []mpm.Event{
			{ID: "mw", Kind: mpm.EvMap, Lane: 0, Alias: "w", Mode: "rw"},
			{ID: "iw", Kind: mpm.EvInvalidate, Lane: 0, Alias: "w"},
			{ID: "cw", Kind: mpm.EvConfirm, Lane: 0, Alias: "w"},
			{ID: "sig", Kind: mpm.EvBarrier, Lane: 2},
			{ID: "mx", Kind: mpm.EvMap, Lane: 1, Alias: "x", Mode: "rx"},
		},
	}
	if bad, pc := in.Validate(); len(bad) != 0 {
		t.Fatal(bad)
	} else {
		_ = pc
	}
	diff, err := MutateConfirmCondition(in, Mutation{
		ConfirmID: "cw", Action: "add", EventID: "sig",
	}, mpm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.AddedUncertain) == 0 {
		t.Fatalf("收紧 confirm 条件应新增不确定项: %+v", diff)
	}
	if len(diff.RefMismatches) != 0 {
		t.Fatalf("变异后实例参考核对不应有分歧: %+v", diff.RefMismatches)
	}
}

func TestMutationValidation(t *testing.T) {
	in := demo.TwoLaneExposure()
	if _, err := MutateConfirmCondition(in, Mutation{ConfirmID: "c-w", Action: "remove", EventID: "ghost"}, mpm.Options{}); err == nil {
		t.Fatal("删除不存在的条件必须报错")
	}
	if _, err := MutateConfirmCondition(in, Mutation{ConfirmID: "m-w", Action: "remove", EventID: "x"}, mpm.Options{}); err == nil {
		t.Fatal("对非 confirm 事件变异必须报错")
	}
}
