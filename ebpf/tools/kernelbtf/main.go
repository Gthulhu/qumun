// Command kernelbtf turns the BTF of tools/kfuncs.bpf.c's object into a stand-in for a sched_ext
// kernel's BTF: each kfunc named as the kernel names it, without the flavor of the declaration in sched-ext/scx's
// compat.bpf.h (scx_bpf_dsq_insert___v2___compat is the kernel's scx_bpf_dsq_insert___v2), with global linkage.
//
// Usage: go run ./tools/kernelbtf kfuncs.bpf.o sched_ext.btf
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf/btf"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: kernelbtf <object> <output>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "kernelbtf:", err)
		os.Exit(1)
	}
}

func run(object, output string) error {
	spec, err := btf.LoadSpec(object)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var types []btf.Type
	for t, err := range spec.All() {
		if err != nil {
			return err
		}
		switch t := t.(type) {
		case *btf.Datasec:
			continue
		case *btf.Func:
			if t.Linkage != btf.ExternFunc {
				continue
			}
			name := t.Name
			if i := strings.LastIndex(name, "___"); i > 0 {
				name = name[:i]
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			types = append(types, &btf.Func{Name: name, Type: t.Type, Linkage: btf.GlobalFunc})
			continue
		}
		types = append(types, t)
	}
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		return err
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		return err
	}
	return os.WriteFile(output, raw, 0o644)
}
