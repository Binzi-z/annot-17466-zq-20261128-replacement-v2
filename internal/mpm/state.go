package mpm

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"

	"example.invalid/securityfixture/internal/mpm/ivl"
)

// 别名生命周期状态。
const (
	stAbsent  = iota // 尚未 map
	stActive         // 在效
	stPending        // 已 invalidate，等待 confirm 生效；旧别名仍有效
	stDead           // confirm 已生效，别名拆除
)

// RangeStatus 是某个理想（合法前缀）下按物理页段聚合的权限视图。
type RangeStatus struct {
	Read    ivl.Set
	Write   ivl.Set
	Execute ivl.Set
}

// Uncertainty 记录无法证明的有效范围/条件，按要求保留为不确定项而非默认放行。
type Uncertainty struct {
	Key    string  `json:"key"`
	Kind   string  `json:"kind"`
	Detail string  `json:"detail"`
	Seg    ivl.Seg `json:"seg"`
	HasSeg bool    `json:"hasSeg"`
}

// Anomaly 记录不违反 DAG、但与生命周期语义冲突的异常部件（例如失效重报）。
type Anomaly struct {
	EventID string `json:"eventId"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
}

// Witness 是一个“写与执行同时存在”的见证：在某合法前缀的某个物理段上
// 同时观察到 W 与 X。Definite=false 表示该见证依赖不确定项（可能世界）。
type Witness struct {
	IdealKey   string   `json:"-"`
	PrefixLen  int      `json:"prefixLen"`
	Prefix     []string `json:"prefix"`
	Seg        ivl.Seg  `json:"seg"`
	Definite   bool     `json:"definite"`
	LinearHint []string `json:"linearHint"`
}

// MarshalJSON 把内部二进制位集 key 以十六进制输出，避免不可读的转义字符。
func (w Witness) MarshalJSON() ([]byte, error) {
	type alias Witness
	return json.Marshal(struct {
		alias
		IdealKeyHex string `json:"idealKeyHex"`
	}{
		alias:       alias(w),
		IdealKeyHex: fmt.Sprintf("%x", w.IdealKey),
	})
}

// EvalResult 是单个理想的完整复核结果。
type EvalResult struct {
	Ideal      Bits
	Status     RangeStatus
	DefOverlap ivl.Set // 确定成立的 W∩X（不含不确定别名贡献的范围）
	PosOverlap ivl.Set // 可能成立的 W∩X（把不确定别名按最不利情况计入）
	Uncertain  []Uncertainty
	Anomalies  []Anomaly
}

type aliasState struct {
	status int
	perm   Perm
	// condUnknown 标记 confirm 已出现但生效条件尚未在当前理想满足，
	// 此时旧别名在“可能世界”里仍有效，相关 W∩X 只能判为可能而非确定。
	condUnknown bool
}

type evalCtx struct {
	in      *Instance
	pc      *Precomp
	phys    []ivl.Seg
	physBad []bool
}

func newEvalCtx(in *Instance, pc *Precomp) *evalCtx {
	c := &evalCtx{in: in, pc: pc, phys: make([]ivl.Seg, len(in.Aliases)), physBad: make([]bool, len(in.Aliases))}
	for i, a := range in.Aliases {
		lo, hi, ovf := a.Phys()
		c.physBad[i] = ovf
		if !ovf {
			c.phys[i] = ivl.Seg{Lo: lo, Hi: hi}
		}
	}
	return c
}

// Evaluator 是对外暴露的逐理想求值器，供独立参考实现复用同一套语义、
// 但使用自己的理想枚举与页级真值。
type Evaluator struct{ c *evalCtx }

// NewEvaluator 构造求值器。
func NewEvaluator(in *Instance, pc *Precomp) *Evaluator {
	return &Evaluator{c: newEvalCtx(in, pc)}
}

// Eval 对给定理想求值。
func (ev *Evaluator) Eval(ideal Bits) EvalResult { return ev.c.Eval(ideal) }

// IdealFromKey 从 Bits.Key() 的字节串重建位集（长度取 pc.N）。
func IdealFromKey(pc *Precomp, key string) Bits {
	b := NewBits(pc.N)
	raw := []byte(key)
	for i := range b.Words {
		if i*8+8 <= len(raw) {
			b.Words[i] = binary.LittleEndian.Uint64(raw[i*8:])
		}
	}
	return b
}

// Eval 对一个 order ideal 做完整语义求值。线性提示取该理想按事件下标
// （同路程序序 + 稳定输入序）的一个合法拓扑序，仅用于报告。
func (c *evalCtx) Eval(ideal Bits) EvalResult {
	in, pc := c.in, c.pc
	states := make([]aliasState, len(in.Aliases))
	for i := range states {
		states[i].status = stAbsent
	}
	var uncert []Uncertainty
	var anoms []Anomaly
	uncSeen := make(map[string]bool)
	anomSeen := make(map[string]bool)
	addUncert := func(k, kind, detail string, seg ivl.Seg, hasSeg bool) {
		if uncSeen[k] {
			return
		}
		uncSeen[k] = true
		uncert = append(uncert, Uncertainty{Key: k, Kind: kind, Detail: detail, Seg: seg, HasSeg: hasSeg})
	}
	addAnom := func(evIdx int, kind, detail string) {
		id := in.Events[evIdx].ID
		k := id + "|" + kind
		if anomSeen[k] {
			return
		}
		anomSeen[k] = true
		anoms = append(anoms, Anomaly{EventID: id, Kind: kind, Detail: detail})
	}

	for _, evIdx := range ideal.Slice() {
		ev := in.Events[evIdx]
		switch ev.Kind {
		case EvMap:
			ai := pc.AliasIdx[ev.Alias]
			perm, _ := ParsePerm(ev.Mode)
			switch states[ai].status {
			case stActive, stPending:
				addAnom(evIdx, "重复映射", fmt.Sprintf("别名 %q 未拆除即被重新 map", ev.Alias))
			case stDead:
				addAnom(evIdx, "死别名复活", fmt.Sprintf("别名 %q 已 confirm 拆除后又被 map", ev.Alias))
			}
			states[ai].status = stActive
			states[ai].perm = perm
			states[ai].condUnknown = false

		case EvPerm:
			ai := pc.AliasIdx[ev.Alias]
			perm, _ := ParsePerm(ev.Mode)
			if states[ai].status == stAbsent || states[ai].status == stDead {
				addAnom(evIdx, "权限转换越界", fmt.Sprintf("别名 %q 不在效时收到 perm 事件", ev.Alias))
				continue
			}
			states[ai].perm = perm

		case EvInvalidate:
			ai := pc.AliasIdx[ev.Alias]
			switch states[ai].status {
			case stPending:
				addAnom(evIdx, "失效重报", fmt.Sprintf("别名 %q 已在待确认状态，invalidate 被重复提交", ev.Alias))
			case stDead:
				addAnom(evIdx, "对死别名校验", fmt.Sprintf("别名 %q 已拆除后再次 invalidate", ev.Alias))
			case stAbsent:
				addAnom(evIdx, "失效越界", fmt.Sprintf("别名 %q 尚未 map 即被 invalidate", ev.Alias))
			default:
				states[ai].status = stPending
			}

		case EvConfirm:
			ai := pc.AliasIdx[ev.Alias]
			if states[ai].status == stAbsent {
				addAnom(evIdx, "确认越界", fmt.Sprintf("别名 %q 尚未 map 即收到 confirm", ev.Alias))
				continue
			}
			if states[ai].status == stDead {
				addAnom(evIdx, "确认重报", fmt.Sprintf("别名 %q 已拆除，confirm 被重复提交（空操作）", ev.Alias))
				continue
			}
			// 生效条件：引用事件必须全部位于当前理想中。
			missing := false
			for _, r := range ev.Require {
				ri := pc.EventIdx[r]
				if !ideal.Has(ri) {
					missing = true
					break
				}
			}
			if missing {
				// 条件未满足：旧别名保持有效。若条件事件在可达空间内根本无法
				// 与本 confirm 同属一个理想（不可达），记为不确定项。
				states[ai].condUnknown = true
				for _, r := range ev.Require {
					ri := pc.EventIdx[r]
					if !ideal.Has(ri) && !coReachable(pc, evIdx, ri) {
						seg, hasSeg := ivl.Seg{}, false
						if !c.physBad[ai] {
							seg, hasSeg = c.phys[ai], true
						}
						addUncert(
							fmt.Sprintf("cond-unreachable:%s:%s", ev.ID, r),
							"生效条件不可达",
							fmt.Sprintf("confirm %q 的生效条件事件 %q 与它不能同属任何合法前缀，别名 %q 的拆除范围无法证明", ev.ID, r, ev.Alias),
							seg, hasSeg)
					}
				}
				continue
			}
			// 条件满足，真正拆除。
			states[ai].status = stDead
		}
	}

	// 汇总物理覆盖。live 包含 active 与 pending（旧别名待确认期间仍有效）。
	var readSegs, writeSegs, execSegs []ivl.Seg
	// uncertainAliases 收集“可能有效/可能失效”的别名，用于可能世界重叠。
	type contrib struct {
		ai   int
		seg  ivl.Seg
		perm Perm
	}
	var definiteLive, possibleLive []contrib
	for ai, st := range states {
		if st.status == stAbsent || st.status == stDead {
			continue
		}
		if c.physBad[ai] {
			addUncert(
				fmt.Sprintf("phys-overflow:alias:%d", ai),
				"物理范围溢出",
				fmt.Sprintf("别名 %q 的物理区间发生整数溢出，有效范围无法证明", in.Aliases[ai].ID),
				ivl.Seg{}, false)
			continue
		}
		seg := c.phys[ai]
		if st.perm.Has(R) {
			readSegs = append(readSegs, seg)
		}
		if st.perm.Has(W) {
			writeSegs = append(writeSegs, seg)
		}
		if st.perm.Has(X) {
			execSegs = append(execSegs, seg)
		}
		entry := contrib{ai: ai, seg: seg, perm: st.perm}
		if st.condUnknown {
			possibleLive = append(possibleLive, entry)
		} else {
			definiteLive = append(definiteLive, entry)
		}
	}

	status := RangeStatus{
		Read:    ivl.FromSegs(readSegs...),
		Write:   ivl.FromSegs(writeSegs...),
		Execute: ivl.FromSegs(execSegs...),
	}

	// 确定世界：只用条件状态明确的别名求 W∩X。
	var dw, dx []ivl.Seg
	for _, e := range definiteLive {
		if e.perm.Has(W) {
			dw = append(dw, e.seg)
		}
		if e.perm.Has(X) {
			dx = append(dx, e.seg)
		}
	}
	defOverlap := ivl.Inter(ivl.FromSegs(dw...), ivl.FromSegs(dx...))

	// 可能世界：把条件不明的别名按最不利情况并入后再求 W∩X。
	pw := append([]ivl.Seg(nil), dw...)
	px := append([]ivl.Seg(nil), dx...)
	for _, e := range possibleLive {
		if e.perm.Has(W) {
			pw = append(pw, e.seg)
		}
		if e.perm.Has(X) {
			px = append(px, e.seg)
		}
	}
	posOverlap := ivl.Inter(ivl.FromSegs(pw...), ivl.FromSegs(px...))

	// 可能世界中超出确定世界的部分登记为不确定段。
	extra := ivl.Sub(posOverlap, defOverlap)
	for _, sg := range extra.Segs {
		addUncert(
			fmt.Sprintf("possible-wx:%s:%d:%d", ideal.Key(), sg.Lo, sg.Hi),
			"可能的WX共存",
			fmt.Sprintf("物理段 [%d,%d) 的 W^X 共存依赖尚未确认的失效条件，无法确定也无法排除", sg.Lo, sg.Hi),
			sg, true)
	}

	sort.SliceStable(uncert, func(i, j int) bool { return uncert[i].Key < uncert[j].Key })
	return EvalResult{
		Ideal:      ideal,
		Status:     status,
		DefOverlap: defOverlap,
		PosOverlap: posOverlap,
		Uncertain:  uncert,
		Anomalies:  anoms,
	}
}

// coReachable 判断 DAG 中两个节点是否能同属某个 order ideal：
// 只要彼此之间不存在任何方向的可达路径即可。
func coReachable(pc *Precomp, a, b int) bool {
	if a == b {
		return true
	}
	if reaches(pc, a, b) || reaches(pc, b, a) {
		return false
	}
	return true
}

// reaches 做从 from 出发的 DFS，判断能否到达 to。
func reaches(pc *Precomp, from, to int) bool {
	seen := make([]bool, pc.N)
	stack := append([]int(nil), pc.Succ[from]...)
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v == to {
			return true
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		stack = append(stack, pc.Succ[v]...)
	}
	return false
}
