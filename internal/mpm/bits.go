package mpm

import "encoding/binary"

// Bits 是引擎内部使用的定长位集，用于表达 order ideal（合法事件前缀）。
type Bits struct {
	N     int
	Words []uint64
}

// NewBits 构造 n 位的零位集。
func NewBits(n int) Bits {
	return Bits{N: n, Words: make([]uint64, (n+63)/64)}
}

// Clone 深拷贝位集。
func (b Bits) Clone() Bits {
	w := make([]uint64, len(b.Words))
	copy(w, b.Words)
	return Bits{N: b.N, Words: w}
}

// Set 置位第 i 位。
func (b Bits) Set(i int) { b.Words[i>>6] |= 1 << uint(i&63) }

// Has 报告第 i 位是否置位。
func (b Bits) Has(i int) bool { return b.Words[i>>6]&(1<<uint(i&63)) != 0 }

// Count 返回置位总数。
func (b Bits) Count() int {
	c := 0
	for _, w := range b.Words {
		for w != 0 {
			w &= w - 1
			c++
		}
	}
	return c
}

// Key 返回可作为 map 键的字符串表示（固定 8 字节小端编码每个 word）。
func (b Bits) Key() string {
	buf := make([]byte, len(b.Words)*8)
	for i, w := range b.Words {
		binary.LittleEndian.PutUint64(buf[i*8:], w)
	}
	return string(buf)
}

// Equal 比较两个位集。
func (b Bits) Equal(o Bits) bool {
	if len(b.Words) != len(o.Words) {
		return false
	}
	for i := range b.Words {
		if b.Words[i] != o.Words[i] {
			return false
		}
	}
	return true
}

// Slice 按事件下标升序输出置位事件，保证输出确定性。
func (b Bits) Slice() []int {
	out := make([]int, 0, b.Count())
	for wi, w := range b.Words {
		base := wi << 6
		for w != 0 {
			t := w & (^w + 1) // 最低置位
			bit := 0
			for t > 1 {
				t >>= 1
				bit++
			}
			out = append(out, base+bit)
			w &= w - 1
		}
	}
	return out
}
