package ref

import (
	"fmt"
	"sort"

	"example.invalid/securityfixture/internal/mpm"
	"example.invalid/securityfixture/internal/mpm/ivl"
)

// Mismatch 描述主引擎与独立参考在某个理想上的一处分歧。
type Mismatch struct {
	IdealKey string
	Kind     string // definite-wx / possible-wx / anomaly / ideal-count
	Detail   string
}

// CrosscheckResult 是双向核对的结论。
type CrosscheckResult struct {
	MainIdeals int
	RefIdeals  int
	Mismatches []Mismatch
}

// Crosscheck 运行主引擎（穷举）与参考实现，逐理想比对：
//  1. 理想集合必须一致（数量与 key）；
//  2. 每个理想的确定/可能 W∩X 段集合必须一致（符号段 vs 逐页重合并）；
//  3. 异常事件集合必须一致。
func Crosscheck(in *mpm.Instance, pc *mpm.Precomp, opt mpm.Options) (*CrosscheckResult, error) {
	main := mpm.Run(in, pc, opt)
	reference, err := Compute(in, pc)
	if err != nil {
		return nil, err
	}
	res := &CrosscheckResult{MainIdeals: main.IdealCount, RefIdeals: len(reference.Ideals)}

	// 重新对参考枚举到的每个理想用主引擎求值器复算：主引擎的 Report 只
	// 保留见证段，因此逐理想比对在这里完成；理想集合与页级真值来自参考。
	mainViews := map[string]mpm.EvalResult{}
	evaluator := mpm.NewEvaluator(in, pc)
	for _, v := range reference.Ideals {
		ideal := mpm.IdealFromKey(pc, v.Key)
		mainViews[v.Key] = evaluator.Eval(ideal)
	}

	if main.IdealCount != len(reference.Ideals) {
		res.Mismatches = append(res.Mismatches, Mismatch{
			Kind:   "ideal-count",
			Detail: fmt.Sprintf("主引擎理想数 %d != 参考理想数 %d", main.IdealCount, len(reference.Ideals)),
		})
	}

	for _, v := range reference.Ideals {
		mv, ok := mainViews[v.Key]
		if !ok {
			res.Mismatches = append(res.Mismatches, Mismatch{IdealKey: v.Key, Kind: "ideal-count", Detail: "主引擎缺少该理想"})
			continue
		}
		if !segEqual(mv.DefOverlap.Segs, v.DefWX) {
			res.Mismatches = append(res.Mismatches, Mismatch{
				IdealKey: v.Key, Kind: "definite-wx",
				Detail: fmt.Sprintf("确定 W∩X 分歧: 主引擎=%v 参考=%v", mv.DefOverlap.Segs, v.DefWX),
			})
		}
		if !segEqual(mv.PosOverlap.Segs, v.PosWX) {
			res.Mismatches = append(res.Mismatches, Mismatch{
				IdealKey: v.Key, Kind: "possible-wx",
				Detail: fmt.Sprintf("可能 W∩X 分歧: 主引擎=%v 参考=%v", mv.PosOverlap.Segs, v.PosWX),
			})
		}
		mainAnom := map[string]bool{}
		for _, a := range mv.Anomalies {
			mainAnom[a.EventID+":"+a.Kind] = true
		}
		refAnom := map[string]bool{}
		for _, a := range v.AnomalyIDs {
			refAnom[a] = true
		}
		if len(mainAnom) != len(refAnom) {
			res.Mismatches = append(res.Mismatches, Mismatch{
				IdealKey: v.Key, Kind: "anomaly",
				Detail: fmt.Sprintf("异常集合分歧: 主引擎=%v 参考=%v", keysOf(mainAnom), v.AnomalyIDs),
			})
		} else {
			for k := range refAnom {
				if !mainAnom[k] {
					res.Mismatches = append(res.Mismatches, Mismatch{IdealKey: v.Key, Kind: "anomaly", Detail: "缺少异常 " + k})
				}
			}
		}
	}
	return res, nil
}

func segEqual(a, b []ivl.Seg) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
