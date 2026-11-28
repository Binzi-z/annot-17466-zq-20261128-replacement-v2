// Package mpm 定义抽象内存保护模型（Memory Protection Model）的输入类型、
// 事件语义与复核入口。模型只描述合成数据，不访问任何真实硬件。
//
// 核心不变量（公开模型）：
//   - 写权限 W 与执行权限 X 在同一物理页上互斥（W^X），复核以物理页段为准，
//     不检查虚拟窗口是否重叠；
//   - 每路处理器（lane）维护独立的映射代（generation），map 安装新一代别名后，
//     旧别名在 invalidate + 满足生效条件的 confirm 完成前继续有效；
//   - confirm 的生效条件是一组事件引用，全部出现在当前前缀中才真正拆除旧别名；
//   - 允许的事件先后由“同路程序序 + 显式 Order 边”组成的 DAG 限定，
//     DAG 的任意 order ideal 都是一个合法事件前缀，ideal 的任意拓扑线性化
//     都是一个合法交错。
package mpm

import (
	"encoding/json"
	"fmt"
	"io"
)

// Perm 是位掩码形式的权限：R 可读、W 可写、X 可执行。
type Perm uint8

const (
	R Perm = 1 << iota
	W
	X
)

// Has 报告是否包含某权限位。
func (p Perm) Has(q Perm) bool { return p&q == q }

// String 用 r/w/x 三字符表示权限。
func (p Perm) String() string {
	b := []byte{'-', '-', '-'}
	if p.Has(R) {
		b[0] = 'r'
	}
	if p.Has(W) {
		b[1] = 'w'
	}
	if p.Has(X) {
		b[2] = 'x'
	}
	return string(b)
}

// ParsePerm 解析 "r"/"rw"/"rwx"/"none" 等权限串，大小写不敏感。
func ParsePerm(s string) (Perm, error) {
	var p Perm
	for _, c := range []byte(s) {
		switch c {
		case 'r', 'R':
			p |= R
		case 'w', 'W':
			p |= W
		case 'x', 'X':
			p |= X
		case 'n', 'o', 'e', ' ', '\t': // none / 空白容错
		default:
			return 0, fmt.Errorf("未知权限字符 %q（在 %q 中）", c, s)
		}
	}
	return p, nil
}

// 事件种类。
const (
	EvMap        = "map"        // 安装别名（携带初始权限）
	EvPerm       = "perm"       // 对在效别名做权限转换
	EvInvalidate = "invalidate" // 发起失效，旧别名进入“待确认”，仍有效
	EvConfirm    = "confirm"    // 条件满足后真正拆除别名
	EvBarrier    = "barrier"    // 排序锚点：保护屏障，本身不改权限状态
)

// Alias 是一条带偏移的区间别名：虚拟半开区间 [VLo,VHi) 映射到物理段
// [PBase+Offset, PBase+Offset+(VHi-VLo))。Gen 是该路上的映射代。
type Alias struct {
	ID     string `json:"id"`
	Lane   int    `json:"lane"`
	Gen    int64  `json:"gen"`
	VLo    int64  `json:"vlo"`
	VHi    int64  `json:"vhi"`
	PBase  int64  `json:"pbase"`
	Offset int64  `json:"offset"`
}

// Phys 返回别名覆盖的物理半开区间与溢出标志。
func (a Alias) Phys() (lo, hi int64, overflow bool) {
	lo, bad1 := addOffset(a.PBase, a.Offset)
	if bad1 {
		return 0, 0, true
	}
	n, bad2 := addOffset(a.VHi, -a.VLo) // 长度 VHi-VLo
	if bad2 || n <= 0 {
		return 0, 0, true
	}
	hi, bad3 := addOffset(lo, n)
	if bad3 {
		return 0, 0, true
	}
	return lo, hi, false
}

// Event 是一个合成事件。字段按 Kind 取用：
// map/perm 用 Mode 与 Alias；invalidate/confirm 用 Alias；
// confirm 额外用 Require 作为生效条件；barrier 只用 ID/Lane 与 Order 边。
type Event struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Lane    int      `json:"lane"`
	Alias   string   `json:"alias,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Require []string `json:"require,omitempty"`
}

// OrderEdge 强制 From 必须先于 To 出现在任何合法前缀/交错中。
type OrderEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Instance 是复核器的完整输入。
type Instance struct {
	Name     string      `json:"name"`
	PageSize int64       `json:"pageSize,omitempty"` // 仅用于报告换算；区间默认以页号计
	Aliases  []Alias     `json:"aliases"`
	Events   []Event     `json:"events"`
	Order    []OrderEdge `json:"order,omitempty"`
}

// Contradiction 描述输入中自相矛盾、无法构成合法模型的部件；
// 这类部件被单独解释并隔离，引擎不会在含矛盾的实例上运行。
type Contradiction struct {
	Part   string `json:"part"`
	Reason string `json:"reason"`
}

// LoadJSON 从字节解析实例（不做语义校验，语义校验走 Validate）。
func LoadJSON(data []byte) (*Instance, error) {
	var in Instance
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("输入 JSON 解析失败: %w", err)
	}
	return &in, nil
}

// ReadInstance 从 reader 读取实例。
func ReadInstance(r io.Reader) (*Instance, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return LoadJSON(raw)
}

// addOffset 与 ivl.AddOffset 同义，局部保留以避免类型层循环依赖的观感。
// 采用有符号比较判定，不能用无符号进位（小负数相加会误报）。
func addOffset(a, b int64) (int64, bool) {
	sum := a + b
	if (b > 0 && sum < a) || (b < 0 && sum > a) {
		return 0, true
	}
	return sum, false
}
