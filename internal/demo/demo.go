// Package demo 提供全部合成演示实例，覆盖题面要求的每一种情形：
// 多级别名、半开边界、失效重报、两路间短暂暴露、矛盾部件、
// 外部生效条件不确定、保护屏障有效/无效对照、规模数据。
// 所有地址与事件均为合成数据。
package demo

import "example.invalid/securityfixture/internal/mpm"

// Catalog 返回全部可用实例（含故意构造矛盾的实例）。
func Catalog() map[string]*mpm.Instance {
	return map[string]*mpm.Instance{
		"two-lane-exposure":  TwoLaneExposure(),
		"multi-level-alias":  MultiLevelAlias(),
		"half-open-boundary": HalfOpenBoundary(),
		"invalid-replay":     InvalidReplay(),
		"external-confirm":   ExternalConfirm(),
		"barrier":            BarrierPair(),
		"large-ranges":       LargeRanges(),
	}
}

// Contradiction 返回一个故意含矛盾的实例，用于矛盾隔离展示。
func Contradiction() *mpm.Instance {
	return &mpm.Instance{
		Name: "contradiction: 顺序约束成环 + 空虚拟区间",
		Aliases: []mpm.Alias{
			{ID: "a-bad", Lane: 0, Gen: 1, VLo: 10, VHi: 10, PBase: 100, Offset: 0},
		},
		Events: []mpm.Event{
			{ID: "e1", Kind: mpm.EvMap, Lane: 0, Alias: "a-bad", Mode: "rw"},
			{ID: "e2", Kind: mpm.EvBarrier, Lane: 0},
		},
		Order: []mpm.OrderEdge{
			{From: "e1", To: "e2"},
			{From: "e2", To: "e1"},
		},
	}
}

// TwoLaneExposure：同一物理页 P100 在两路切换之间短暂暴露。
// lane0 的旧写别名在 confirm（带条件）前一直有效，lane1 的执行别名
// 可以先于该 confirm 提交，从而在 P100 上同时出现 W 与 X。
func TwoLaneExposure() *mpm.Instance {
	return &mpm.Instance{
		Name: "两路切换间同一物理页短暂暴露（W^X 违规）",
		Aliases: []mpm.Alias{
			{ID: "a-w", Lane: 0, Gen: 1, VLo: 0, VHi: 2, PBase: 100, Offset: 0},    // 物理 [100,102)
			{ID: "a-w2", Lane: 0, Gen: 2, VLo: 10, VHi: 12, PBase: 300, Offset: 0}, // 新一代，不同物理页
			{ID: "a-x", Lane: 1, Gen: 1, VLo: 50, VHi: 51, PBase: 100, Offset: 0},  // 物理 [100,101)
		},
		Events: []mpm.Event{
			{ID: "m-w", Kind: mpm.EvMap, Lane: 0, Alias: "a-w", Mode: "rw"},
			{ID: "i-w", Kind: mpm.EvInvalidate, Lane: 0, Alias: "a-w"},
			{ID: "m-w2", Kind: mpm.EvMap, Lane: 0, Alias: "a-w2", Mode: "rw"},
			// ext-sync 在独立路：confirm 的生效条件可能先于/后于别路提交，
			// 甚至长时间不到位，旧写别名在此之前一直保持有效。
			{ID: "ext-sync", Kind: mpm.EvBarrier, Lane: 2},
			{ID: "c-w", Kind: mpm.EvConfirm, Lane: 0, Alias: "a-w", Require: []string{"ext-sync"}},
			{ID: "m-x", Kind: mpm.EvMap, Lane: 1, Alias: "a-x", Mode: "rx"},
		},
	}
}

// MultiLevelAlias：同一路连续三代映射，验证独立映射代与多级别名叠加。
func MultiLevelAlias() *mpm.Instance {
	return &mpm.Instance{
		Name: "多级别名：三代映射、旧代待确认期间与新代并存",
		Aliases: []mpm.Alias{
			{ID: "g1", Lane: 0, Gen: 1, VLo: 0, VHi: 4, PBase: 200, Offset: 0},    // [200,204) rw
			{ID: "g2", Lane: 0, Gen: 2, VLo: 8, VHi: 10, PBase: 202, Offset: 0},   // [202,204) 与 g1 重叠
			{ID: "g3", Lane: 1, Gen: 1, VLo: 40, VHi: 42, PBase: 203, Offset: -1}, // 偏移：[202,204) rx
		},
		Events: []mpm.Event{
			{ID: "map-g1", Kind: mpm.EvMap, Lane: 0, Alias: "g1", Mode: "rw"},
			{ID: "map-g2", Kind: mpm.EvMap, Lane: 0, Alias: "g2", Mode: "r"},
			{ID: "inv-g1", Kind: mpm.EvInvalidate, Lane: 0, Alias: "g1"},
			{ID: "map-g3", Kind: mpm.EvMap, Lane: 1, Alias: "g3", Mode: "rx"},
			{ID: "sync", Kind: mpm.EvBarrier, Lane: 1},
			{ID: "cfm-g1", Kind: mpm.EvConfirm, Lane: 0, Alias: "g1", Require: []string{"sync"}},
		},
	}
}

// HalfOpenBoundary：物理段仅相邻不重叠时不得误报；再用跨一段的别名制造真实重叠。
func HalfOpenBoundary() *mpm.Instance {
	return &mpm.Instance{
		Name: "半开边界：相邻段 [400,410) 与 [410,420) 不互斥，跨段 [409,411) 才互斥",
		Aliases: []mpm.Alias{
			{ID: "w-left", Lane: 0, Gen: 1, VLo: 0, VHi: 10, PBase: 400, Offset: 0},  // [400,410) rw
			{ID: "x-right", Lane: 1, Gen: 1, VLo: 0, VHi: 10, PBase: 410, Offset: 0}, // [410,420) rx，仅相邻
			{ID: "x-touch", Lane: 1, Gen: 2, VLo: 0, VHi: 2, PBase: 410, Offset: -1}, // [409,411) rx，真实跨越边界
		},
		Events: []mpm.Event{
			{ID: "m-wl", Kind: mpm.EvMap, Lane: 0, Alias: "w-left", Mode: "rw"},
			{ID: "m-xr", Kind: mpm.EvMap, Lane: 1, Alias: "x-right", Mode: "rx"},
			{ID: "m-xt", Kind: mpm.EvMap, Lane: 1, Alias: "x-touch", Mode: "rx"},
		},
	}
}

// InvalidReplay：同一别名 invalidate 两次、confirm 两次，验证失效重报被识别为异常。
func InvalidReplay() *mpm.Instance {
	return &mpm.Instance{
		Name: "失效重报：重复 invalidate / confirm 作为异常部件单列，且不破坏 W^X",
		Aliases: []mpm.Alias{
			{ID: "a", Lane: 0, Gen: 1, VLo: 0, VHi: 3, PBase: 700, Offset: 0},
		},
		Events: []mpm.Event{
			{ID: "m1", Kind: mpm.EvMap, Lane: 0, Alias: "a", Mode: "rw"},
			{ID: "i1", Kind: mpm.EvInvalidate, Lane: 0, Alias: "a"},
			{ID: "i2", Kind: mpm.EvInvalidate, Lane: 0, Alias: "a"},
			{ID: "c1", Kind: mpm.EvConfirm, Lane: 0, Alias: "a"},
			{ID: "c2", Kind: mpm.EvConfirm, Lane: 0, Alias: "a"},
		},
	}
}

// ExternalConfirm：confirm 的生效条件与 confirm 在 DAG 上互不可达，
// 拆除范围无法证明，必须保留为不确定项（可能世界出现 W∩X）。
func ExternalConfirm() *mpm.Instance {
	return &mpm.Instance{
		Name: "外部生效条件：确认条件可能永远不到位，W∩X 只能判为可能",
		Aliases: []mpm.Alias{
			{ID: "aw", Lane: 0, Gen: 1, VLo: 0, VHi: 2, PBase: 900, Offset: 0}, // [900,902) rw
			{ID: "ax", Lane: 1, Gen: 1, VLo: 0, VHi: 2, PBase: 901, Offset: 0}, // [901,903) rx
		},
		Events: []mpm.Event{
			{ID: "mw", Kind: mpm.EvMap, Lane: 0, Alias: "aw", Mode: "rw"},
			{ID: "iw", Kind: mpm.EvInvalidate, Lane: 0, Alias: "aw"},
			{ID: "hw", Kind: mpm.EvConfirm, Lane: 0, Alias: "aw", Require: []string{"ext-signal"}},
			{ID: "ext-signal", Kind: mpm.EvBarrier, Lane: 2},
			{ID: "mx", Kind: mpm.EvMap, Lane: 1, Alias: "ax", Mode: "rx"},
		},
	}
}

// BarrierPair：同一份冲突，弱屏障（只在 invalidate 后）无法消除见证，
// 强屏障（要求 confirm 完成后才放行执行映射）可以消除全部见证。
func BarrierPair() *mpm.Instance {
	return &mpm.Instance{
		Name: "屏障对照：弱屏障有残余见证，强屏障消除全部见证",
		Aliases: []mpm.Alias{
			{ID: "bw", Lane: 0, Gen: 1, VLo: 0, VHi: 2, PBase: 500, Offset: 0},
			{ID: "bx", Lane: 1, Gen: 1, VLo: 0, VHi: 2, PBase: 500, Offset: 0},
		},
		Events: []mpm.Event{
			{ID: "bm", Kind: mpm.EvMap, Lane: 0, Alias: "bw", Mode: "rw"},
			{ID: "bi", Kind: mpm.EvInvalidate, Lane: 0, Alias: "bw"},
			{ID: "bc", Kind: mpm.EvConfirm, Lane: 0, Alias: "bw"},
			{ID: "bxm", Kind: mpm.EvMap, Lane: 1, Alias: "bx", Mode: "rx"},
		},
	}
}

// BarrierEdges 返回弱/强两套屏障加边方案。
func BarrierEdges() (weak, strong []mpm.OrderEdge) {
	weak = []mpm.OrderEdge{{From: "bi", To: "bxm"}}
	strong = []mpm.OrderEdge{{From: "bc", To: "bxm"}}
	return weak, strong
}

// LargeRanges：少量别名覆盖巨型物理空间，用于验证不逐页展开；
// 段长度远大于任何逐页方案可接受的预算，但段数量恒定。
func LargeRanges() *mpm.Instance {
	const tera = int64(1) << 40 // 合成地址，不实际分配
	return &mpm.Instance{
		Name:     "规模数据：TB 级物理范围以少量段表示，禁止逐页展开",
		PageSize: 4096,
		Aliases: []mpm.Alias{
			{ID: "L-w", Lane: 0, Gen: 1, VLo: 0, VHi: tera, PBase: 0, Offset: 0},
			{ID: "L-x", Lane: 1, Gen: 1, VLo: 0, VHi: tera, PBase: tera / 2, Offset: 0},
			{ID: "L-w2", Lane: 0, Gen: 2, VLo: 0, VHi: 8, PBase: 10 * tera, Offset: 0},
		},
		Events: []mpm.Event{
			{ID: "L-mw", Kind: mpm.EvMap, Lane: 0, Alias: "L-w", Mode: "rw"},
			{ID: "L-mx", Kind: mpm.EvMap, Lane: 1, Alias: "L-x", Mode: "rx"},
			{ID: "L-iw", Kind: mpm.EvInvalidate, Lane: 0, Alias: "L-w"},
			{ID: "L-mw2", Kind: mpm.EvMap, Lane: 0, Alias: "L-w2", Mode: "rw"},
			{ID: "L-sync", Kind: mpm.EvBarrier, Lane: 1},
			{ID: "L-cw", Kind: mpm.EvConfirm, Lane: 0, Alias: "L-w", Require: []string{"L-sync"}},
		},
	}
}
