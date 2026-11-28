// Package ivl 提供半开整数区间（页号或字节地址）上的符号化集合运算。
//
// 复核器在大规模物理空间上不能逐页展开，所有覆盖范围都以规范化的
// 互不相交半开区间段 [Lo, Hi) 表示，并集、交集、减法都在段列表上完成。
// 任何长度/加法计算发生 int64 溢出时返回 overflow=true，由上层保留为
// 不确定项，而不是悄悄回绕。
package ivl

import (
	"math/bits"
	"sort"
)

// Seg 是一个半开区间 [Lo, Hi)，Lo < Hi 才有效。
type Seg struct {
	Lo int64
	Hi int64
}

// Valid 报告区间是否为非空的合法半开区间。
func (s Seg) Valid() bool { return s.Lo < s.Hi }

// Len 返回区间长度与溢出标志；Hi-Lo 在数学上不可能溢出 int64
// （两者同为 int64 且 Lo<Hi），溢出只可能出现在带偏移的加法里。
func (s Seg) Len() (int64, bool) {
	if !s.Valid() {
		return 0, false
	}
	return s.Hi - s.Lo, false
}

// AddOffset 计算 base+off，检测有符号溢出（无符号进位不等于有符号溢出，
// 例如两个小负数相加可能产生无符号回绕但结果仍在 int64 内）。
func AddOffset(base, off int64) (int64, bool) {
	sum := base + off
	// 正溢出：和小于任一正操作数；负溢出：和大于任一负操作数。
	if (off > 0 && sum < base) || (off < 0 && sum > base) {
		return 0, true
	}
	return sum, false
}

// Set 是规范化（已排序、互不相交、相邻段已合并）的区间集合。
type Set struct {
	Segs []Seg
}

// Empty 报告集合是否为空。
func (s *Set) Empty() bool { return len(s.Segs) == 0 }

// normalize 排序并合并重叠/相邻段，丢弃空段。
func normalize(segs []Seg) []Seg {
	keep := segs[:0:0]
	for _, sg := range segs {
		if sg.Valid() {
			keep = append(keep, sg)
		}
	}
	if len(keep) <= 1 {
		return keep
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].Lo < keep[j].Lo })
	out := keep[:1]
	for _, sg := range keep[1:] {
		last := &out[len(out)-1]
		if sg.Lo <= last.Hi { // 相邻（==）也合并，保持段数最少
			if sg.Hi > last.Hi {
				last.Hi = sg.Hi
			}
			continue
		}
		out = append(out, sg)
	}
	return out
}

// FromSegs 用若干区间构造规范化集合。
func FromSegs(segs ...Seg) Set {
	return Set{Segs: normalize(append([]Seg(nil), segs...))}
}

// Union 返回并集。
func Union(a, b Set) Set {
	all := make([]Seg, 0, len(a.Segs)+len(b.Segs))
	all = append(all, a.Segs...)
	all = append(all, b.Segs...)
	return Set{Segs: normalize(all)}
}

// Inter 返回交集；两个规范化集合做双指针归并。
func Inter(a, b Set) Set {
	var out []Seg
	i, j := 0, 0
	for i < len(a.Segs) && j < len(b.Segs) {
		lo := a.Segs[i].Lo
		if b.Segs[j].Lo > lo {
			lo = b.Segs[j].Lo
		}
		hi := a.Segs[i].Hi
		if b.Segs[j].Hi < hi {
			hi = b.Segs[j].Hi
		}
		if lo < hi {
			out = append(out, Seg{Lo: lo, Hi: hi})
		}
		if a.Segs[i].Hi < b.Segs[j].Hi {
			i++
		} else {
			j++
		}
	}
	return Set{Segs: out}
}

// Sub 返回 a-b：按 b 的段依次切分 a。
func Sub(a, b Set) Set {
	cur := append([]Seg(nil), a.Segs...)
	for _, cut := range b.Segs {
		var nxt []Seg
		for _, sg := range cur {
			if cut.Hi <= sg.Lo || cut.Lo >= sg.Hi {
				nxt = append(nxt, sg) // 不相交
				continue
			}
			if cut.Lo > sg.Lo {
				nxt = append(nxt, Seg{Lo: sg.Lo, Hi: cut.Lo})
			}
			if cut.Hi < sg.Hi {
				nxt = append(nxt, Seg{Lo: cut.Hi, Hi: sg.Hi})
			}
		}
		cur = nxt
	}
	return Set{Segs: normalize(cur)}
}

// Equal 做规范化后的结构相等比较。
func Equal(a, b Set) bool {
	if len(a.Segs) != len(b.Segs) {
		return false
	}
	for i := range a.Segs {
		if a.Segs[i] != b.Segs[i] {
			return false
		}
	}
	return true
}

// TotalLen 求所有段长度之和；段间互不相交，溢出即报告。
func TotalLen(s Set) (int64, bool) {
	var total uint64
	for _, sg := range s.Segs {
		n := uint64(sg.Hi - sg.Lo)
		sum, carry := bits.Add64(total, n, 0)
		if carry != 0 || sum > 1<<63-1 {
			return 0, true
		}
		total = sum
	}
	return int64(total), false
}

// Contains 报告点 x 是否落在集合内。
func Contains(s Set, x int64) bool {
	i := sort.Search(len(s.Segs), func(i int) bool { return s.Segs[i].Hi > x })
	return i < len(s.Segs) && x >= s.Segs[i].Lo
}
