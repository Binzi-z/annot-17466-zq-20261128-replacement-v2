// mpv 是抽象内存保护模型的离线复核器命令行入口，只依赖 Go 标准库。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"example.invalid/securityfixture/internal/demo"
	"example.invalid/securityfixture/internal/mpm"
	"example.invalid/securityfixture/internal/ref"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "demo":
		return cmdDemo(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "crosscheck":
		return cmdCrosscheck(args[1:])
	case "mutate":
		return cmdMutate(args[1:])
	case "barrier":
		return cmdBarrier(args[1:])
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("未知子命令 %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `mpv — 抽象内存保护模型离线复核器（Windows Go 标准库）

用法:
  mpv demo [名称] [--json] [--bound N]      运行内置合成实例（名称可空=全部）
  mpv check -f 实例.json [--json] [--bound N]
  mpv crosscheck -f 实例.json                主引擎 vs 独立逐页参考，逐理想核对
  mpv mutate -f 实例.json --confirm C --event E --action remove|add
  mpv barrier -f 实例.json --id B --edge F:T [--edge F2:T2 ...]
  mpv help
`)
}

func loadFile(path string) (*mpm.Instance, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return mpm.LoadJSON(raw)
}

func validateOrExplain(in *mpm.Instance) (*mpm.Precomp, error) {
	bad, pc := in.Validate()
	if len(bad) > 0 {
		fmt.Printf("实例 %q 存在 %d 个矛盾部件，已隔离，不运行复核：\n", in.Name, len(bad))
		for _, c := range bad {
			fmt.Printf("  - [%s] %s\n", c.Part, c.Reason)
		}
		return nil, errContradiction
	}
	return pc, nil
}

var errContradiction = fmt.Errorf("实例含矛盾部件")

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "输出 JSON")
	bound := fs.Int("bound", 0, "大规模有界搜索的理想数上限（0=穷举）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cat := demo.Catalog()
	if fs.NArg() > 0 {
		name := fs.Arg(0)
		in, ok := cat[name]
		if !ok {
			return fmt.Errorf("内置实例 %q 不存在，可选: %v", name, names(cat))
		}
		return reportOne(name, in, *asJSON, *bound)
	}
	if *asJSON {
		out := map[string]any{}
		for name, in := range cat {
			bad, pc := in.Validate()
			if len(bad) > 0 {
				out[name] = map[string]any{"contradictions": bad}
				continue
			}
			out[name] = mpm.Run(in, pc, mpm.Options{MaxIdeals: *bound})
		}
		return printJSON(out)
	}
	for _, name := range sortedNames(cat) {
		fmt.Println("================================================================")
		if err := reportOne(name, cat[name], false, *bound); err != nil && err != errContradiction {
			return err
		}
	}
	fmt.Println("================================================================")
	reportContradictionDemo()
	reportBarrierDemo()
	reportMutationDemo()
	return nil
}

func reportOne(name string, in *mpm.Instance, asJSON bool, bound int) error {
	pc, err := validateOrExplain(in)
	if err != nil {
		return err
	}
	opt := mpm.Options{MaxIdeals: bound}
	rep := mpm.Run(in, pc, opt)
	if asJSON {
		return printJSON(rep)
	}
	printReport(name, in, rep)
	if bound > 0 {
		lr := mpm.RunBounded(in, pc, bound)
		printBounded(lr)
	}
	return nil
}
func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	file := fs.String("f", "", "实例 JSON 文件")
	asJSON := fs.Bool("json", false, "输出 JSON")
	bound := fs.Int("bound", 0, "有界搜索理想数上限")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("check 需要 -f 指定实例文件")
	}
	in, err := loadFile(*file)
	if err != nil {
		return err
	}
	return reportOne(*file, in, *asJSON, *bound)
}

func cmdCrosscheck(args []string) error {
	fs := flag.NewFlagSet("crosscheck", flag.ContinueOnError)
	file := fs.String("f", "", "实例 JSON 文件")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("crosscheck 需要 -f 指定实例文件")
	}
	in, err := loadFile(*file)
	if err != nil {
		return err
	}
	pc, err := validateOrExplain(in)
	if err != nil {
		return err
	}
	res, err := ref.Crosscheck(in, pc, mpm.Options{})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("独立参考核对：主引擎理想 %d 个，参考理想 %d 个，分歧 %d 处\n",
		res.MainIdeals, res.RefIdeals, len(res.Mismatches))
	for _, m := range res.Mismatches {
		fmt.Printf("  - [%s] %s %s\n", m.Kind, m.IdealKey, m.Detail)
	}
	if len(res.Mismatches) == 0 {
		fmt.Println("结论：两套实现在每个合法前缀上的确定/可能 W∩X 段与异常集合完全一致。")
	}
	return nil
}

func cmdMutate(args []string) error {
	fs := flag.NewFlagSet("mutate", flag.ContinueOnError)
	file := fs.String("f", "", "实例 JSON 文件")
	confirm := fs.String("confirm", "", "目标 confirm 事件 ID")
	event := fs.String("event", "", "被增删的生效条件事件 ID")
	action := fs.String("action", "", "remove 或 add")
	asJSON := fs.Bool("json", false, "输出 JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" || *confirm == "" || *event == "" || *action == "" {
		return fmt.Errorf("mutate 需要 -f、--confirm、--event、--action 全部参数")
	}
	in, err := loadFile(*file)
	if err != nil {
		return err
	}
	diff, err := ref.MutateConfirmCondition(in, ref.Mutation{
		ConfirmID: *confirm, EventID: *event, Action: *action,
	}, mpm.Options{})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(diff)
	}
	printMutation(diff)
	return nil
}

func cmdBarrier(args []string) error {
	fs := flag.NewFlagSet("barrier", flag.ContinueOnError)
	file := fs.String("f", "", "实例 JSON 文件")
	id := fs.String("id", "", "屏障事件 ID（仅用于标注）")
	asJSON := fs.Bool("json", false, "输出 JSON")
	var edges edgeList
	fs.Var(&edges, "edge", "顺序边 from:to，可重复指定多次")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" || len(edges) == 0 {
		return fmt.Errorf("barrier 需要 -f 且至少一条 --edge from:to")
	}
	in, err := loadFile(*file)
	if err != nil {
		return err
	}
	pc, err := validateOrExplain(in)
	if err != nil {
		return err
	}
	before := mpm.Run(in, pc, mpm.Options{})
	verdict, _ := mpm.AnalyzeBarrier(in, before, *id, edges, mpm.Options{})
	if *asJSON {
		return printJSON(verdict)
	}
	printBarrier(verdict)
	return nil
}

type edgeList []mpm.OrderEdge

// String 实现 flag.Value。
func (e *edgeList) String() string { return fmt.Sprint([]mpm.OrderEdge(*e)) }

// Set 解析 "from:to" 形式的一条顺序边。
func (e *edgeList) Set(v string) error {
	colon := -1
	for i := 0; i < len(v); i++ {
		if v[i] == ':' {
			colon = i
			break
		}
	}
	if colon <= 0 || colon == len(v)-1 {
		return fmt.Errorf("边格式应为 from:to，得到 %q", v)
	}
	*e = append(*e, mpm.OrderEdge{From: v[:colon], To: v[colon+1:]})
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func names(m map[string]*mpm.Instance) []string { return sortedNames(m) }

func sortedNames(m map[string]*mpm.Instance) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
