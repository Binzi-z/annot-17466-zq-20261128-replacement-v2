package ref

import (
	"fmt"
	"sort"

	"example.invalid/securityfixture/internal/mpm"
)

// Mutation 描述对一条 confirm 失效条件的单点修改。
type Mutation struct {
	ConfirmID string `json:"confirmId"`
	Action    string `json:"action"` // remove / add
	EventID   string `json:"eventId"`
}

// ScopeSnapshot 是一次复核在“理想层面”的实际复核范围，用于变异前后对比。
type ScopeSnapshot struct {
	IdealCount    int      `json:"idealCount"`
	Interleavings int      `json:"interleavings"`
	WitnessKeys   []string `json:"witnessKeys"`
	UncertainKeys []string `json:"uncertainKeys"`
	AnomalyKeys   []string `json:"anomalyKeys"`
	Truncated     bool     `json:"truncated"`
}

// MutationDiff 是修改一条失效条件前后的复核范围差异。
type MutationDiff struct {
	Mutation         Mutation      `json:"mutation"`
	Before           ScopeSnapshot `json:"before"`
	After            ScopeSnapshot `json:"after"`
	AddedWitness     []string      `json:"addedWitness"`
	RemovedWitness   []string      `json:"removedWitness"`
	AddedUncertain   []string      `json:"addedUncertain"`
	RemovedUncertain []string      `json:"removedUncertain"`
	RefMismatches    []Mismatch    `json:"refMismatches"`
	Note             string        `json:"note"`
}

func snapshot(in *mpm.Instance, pc *mpm.Precomp, opt mpm.Options) (ScopeSnapshot, *mpm.Report) {
	rep := mpm.Run(in, pc, opt)
	s := ScopeSnapshot{
		IdealCount:    rep.IdealCount,
		Interleavings: rep.Interleavings,
		Truncated:     rep.Truncated,
	}
	seen := map[string]bool{}
	for _, w := range rep.AllWitnesses {
		k := fmt.Sprintf("%x@%d:[%d,%d)", w.IdealKey, w.PrefixLen, w.Seg.Lo, w.Seg.Hi)
		if !seen[k] {
			seen[k] = true
			s.WitnessKeys = append(s.WitnessKeys, k)
		}
	}
	for _, u := range rep.Uncertain {
		s.UncertainKeys = append(s.UncertainKeys, u.Key)
	}
	for _, a := range rep.Anomalies {
		s.AnomalyKeys = append(s.AnomalyKeys, a.EventID+":"+a.Kind)
	}
	sort.Strings(s.WitnessKeys)
	sort.Strings(s.UncertainKeys)
	sort.Strings(s.AnomalyKeys)
	return s, rep
}

// MutateConfirmCondition 修改 confirmID 的一条生效条件（remove 删条件、
// add 增条件），对比前后两次复核的实际范围，并用独立参考核对变异后实例。
func MutateConfirmCondition(in *mpm.Instance, m Mutation, opt mpm.Options) (*MutationDiff, error) {
	bad0, pc0 := in.Validate()
	if len(bad0) > 0 {
		return nil, fmt.Errorf("原实例存在矛盾，拒绝变异: %v", bad0)
	}
	before, _ := snapshot(in, pc0, opt)

	mut := in.Clone()
	idx := -1
	for i, e := range mut.Events {
		if e.ID == m.ConfirmID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("找不到 confirm 事件 %q", m.ConfirmID)
	}
	if mut.Events[idx].Kind != mpm.EvConfirm {
		return nil, fmt.Errorf("事件 %q 不是 confirm", m.ConfirmID)
	}
	req := mut.Events[idx].Require
	switch m.Action {
	case "remove":
		out := req[:0]
		found := false
		for _, r := range req {
			if r == m.EventID {
				found = true
				continue
			}
			out = append(out, r)
		}
		if !found {
			return nil, fmt.Errorf("confirm %q 的生效条件中没有事件 %q", m.ConfirmID, m.EventID)
		}
		mut.Events[idx].Require = out
	case "add":
		for _, r := range req {
			if r == m.EventID {
				return nil, fmt.Errorf("条件事件 %q 已存在", m.EventID)
			}
		}
		mut.Events[idx].Require = append(mut.Events[idx].Require, m.EventID)
	default:
		return nil, fmt.Errorf("未知变异动作 %q", m.Action)
	}

	bad1, pc1 := mut.Validate()
	if len(bad1) > 0 {
		return nil, fmt.Errorf("变异后实例产生矛盾: %v", bad1)
	}
	after, _ := snapshot(mut, pc1, opt)

	diff := &MutationDiff{Mutation: m, Before: before, After: after}
	diff.AddedWitness = minus(after.WitnessKeys, before.WitnessKeys)
	diff.RemovedWitness = minus(before.WitnessKeys, after.WitnessKeys)
	diff.AddedUncertain = minus(after.UncertainKeys, before.UncertainKeys)
	diff.RemovedUncertain = minus(before.UncertainKeys, after.UncertainKeys)

	// 独立参考核对变异后实例，确保范围变化来自语义本身而非引擎偏差。
	cc, err := Crosscheck(mut, pc1, opt)
	if err != nil {
		diff.Note = "变异后实例无法逐页参考核对: " + err.Error()
	} else {
		diff.RefMismatches = cc.Mismatches
	}
	switch {
	case len(diff.AddedWitness) > 0:
		diff.Note = "条件放松后出现新的 W∩X 见证，复核范围必须扩大覆盖这些前缀"
	case len(diff.RemovedWitness) > 0:
		diff.Note = "条件收紧后部分见证消失，但理想空间不变；差异仅限见证集合"
	default:
		diff.Note = "合法前缀（理想）数量不变，条件修改只改变见证/不确定集合，未改变可达事件空间"
	}
	return diff, nil
}

func minus(a, b []string) []string {
	bm := map[string]bool{}
	for _, x := range b {
		bm[x] = true
	}
	var out []string
	for _, x := range a {
		if !bm[x] {
			out = append(out, x)
		}
	}
	return out
}
