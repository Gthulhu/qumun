module github.com/Gthulhu/qumun/ebpf

go 1.26.0

replace github.com/kyleseneker/tinybpf => github.com/Gthulhu/tinybpf v0.0.0-20261201024219-9394cc4fbcaf

tool github.com/kyleseneker/tinybpf/cmd/tinybpf

require (
	github.com/cilium/ebpf v0.22.0
	github.com/kyleseneker/tinybpf v0.9.0
)

require golang.org/x/sys v0.43.0 // indirect
