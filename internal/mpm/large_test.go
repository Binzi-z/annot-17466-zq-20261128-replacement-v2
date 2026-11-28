package mpm_test

import (
	"testing"

	"example.invalid/securityfixture/internal/demo"
	"example.invalid/securityfixture/internal/mpm"
)

func TestBoundedBFSMatchesExhaustive(t *testing.T) {
	for name, in := range demo.Catalog() {
		bad, pc := in.Validate()
		if len(bad) != 0 {
			continue
		}
		full := mpm.Run(in, pc, mpm.Options{})
		bounded := mpm.RunBounded(in, pc, 0) // 0 = 不设限
		if bounded.Truncated {
			t.Fatalf("%s: 无 bound 时不应截断", name)
		}
		if full.Shortest == nil {
			if bounded.Shortest != nil {
				t.Fatalf("%s: 穷举无见证而 BFS 有见证", name)
			}
			continue
		}
		if bounded.Shortest == nil || bounded.Shortest.PrefixLen != full.Shortest.PrefixLen {
			t.Fatalf("%s: BFS 最短前缀与穷举不一致", name)
		}
		if bounded.Smallest == nil || bounded.Smallest.Seg != full.Smallest.Seg {
			t.Fatalf("%s: BFS 最小物理段与穷举不一致: %v vs %v", name, bounded.Smallest, full.Smallest)
		}
	}
}

func TestBoundedTruncation(t *testing.T) {
	in := demo.Catalog()["external-confirm"]
	_, pc := in.Validate()
	b := mpm.RunBounded(in, pc, 2)
	if !b.Truncated || b.IdealsVisited != 2 {
		t.Fatalf("bound=2 应在访问 2 个理想后截断: %+v", b)
	}
	hasUncertain := false
	for _, u := range b.Uncertain {
		if u.Kind == "有界搜索截断" {
			hasUncertain = true
		}
	}
	if !hasUncertain {
		t.Fatal("有界截断必须登记不确定项")
	}
}

func TestLargeRangesStaySegmental(t *testing.T) {
	in := demo.LargeRanges()
	_, pc := in.Validate()
	rep := mpm.Run(in, pc, mpm.Options{})
	lr := mpm.RunBounded(in, pc, 0)
	// 物理范围达 TB 级，但任意理想内段数量必须保持在别名数量级，绝不逐页。
	if lr.RangeCount > len(in.Aliases)*3 {
		t.Fatalf("段数量异常膨胀，疑似逐页展开: peak=%d aliases=%d", lr.RangeCount, len(in.Aliases))
	}
	if rep.Shortest == nil {
		t.Fatal("TB 级重叠应产生见证")
	}
	// 最小段长度本身是巨型段，证明运算在符号段上完成而非按页计数。
	if rep.Smallest.Seg.Hi-rep.Smallest.Seg.Lo < (int64(1) << 30) {
		t.Fatalf("规模实例的最小段仍应为巨型符号段: %v", rep.Smallest.Seg)
	}
}
