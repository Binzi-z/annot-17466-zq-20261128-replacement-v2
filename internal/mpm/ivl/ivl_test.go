package ivl

import "testing"

func TestSetAlgebra(t *testing.T) {
	a := FromSegs(Seg{Lo: 0, Hi: 10}, Seg{Lo: 20, Hi: 30})
	b := FromSegs(Seg{Lo: 5, Hi: 25})
	got := Inter(a, b)
	want := FromSegs(Seg{Lo: 5, Hi: 10}, Seg{Lo: 20, Hi: 25})
	if !Equal(got, want) {
		t.Fatalf("交集错误: got %v want %v", got.Segs, want.Segs)
	}
	if !Equal(Sub(a, b), FromSegs(Seg{Lo: 0, Hi: 5}, Seg{Lo: 25, Hi: 30})) {
		t.Fatalf("差集错误: %v", Sub(a, b).Segs)
	}
	// 相邻段必须被合并，且相邻不等于相交（半开边界语义）。
	adj := Inter(FromSegs(Seg{Lo: 0, Hi: 5}), FromSegs(Seg{Lo: 5, Hi: 9}))
	if !adj.Empty() {
		t.Fatalf("半开相邻段不得相交: %v", adj.Segs)
	}
	uni := Union(FromSegs(Seg{Lo: 0, Hi: 5}), FromSegs(Seg{Lo: 5, Hi: 9}))
	if len(uni.Segs) != 1 || uni.Segs[0] != (Seg{Lo: 0, Hi: 9}) {
		t.Fatalf("相邻段并集应合并: %v", uni.Segs)
	}
	// 跨一个边界点的段与两侧各相交一页。
	cross := FromSegs(Seg{Lo: 4, Hi: 6})
	if l, _ := TotalLen(Inter(cross, FromSegs(Seg{Lo: 0, Hi: 5}))); l != 1 {
		t.Fatalf("半开边界左侧长度应为 1, got %d", l)
	}
	if l, _ := TotalLen(Inter(cross, FromSegs(Seg{Lo: 5, Hi: 9}))); l != 1 {
		t.Fatalf("半开边界右侧长度应为 1, got %d", l)
	}
}

func TestOverflow(t *testing.T) {
	if _, ok := AddOffset(1<<62, 1<<62); !ok {
		t.Fatal("正溢出未检出")
	}
	// -2^62 + (-2^62-1) = -2^63-1，超出 int64 下界，必须检出。
	if _, ok := AddOffset(-(1 << 62), -(1<<62)-1); !ok {
		t.Fatal("负溢出未检出")
	}
	// 边界值 -2^63 本身可表示，不应误报。
	if v, ok := AddOffset(-(1 << 62), -(1 << 62)); ok || v != -(1<<63) {
		t.Fatalf("下界边界值误报: v=%d ok=%v", v, ok)
	}
	if v, ok := AddOffset(1<<62, -(1 << 62)); ok || v != 0 {
		t.Fatalf("异号相加误报溢出: v=%d ok=%v", v, ok)
	}
	// TotalLen 溢出：两段分居零点两侧，长度之和达到 2^63。
	big := FromSegs(Seg{Lo: 0, Hi: 1 << 62}, Seg{Lo: -(1 << 62), Hi: 0})
	if _, ok := TotalLen(big); !ok {
		t.Fatal("总长溢出未检出")
	}
}
