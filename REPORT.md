# 实施与验证记录

## Go module zip 与合成测试（当前）

4 个 IPv6 fixture 文件名中的 `:` 改为 `~`，Go 和 Python 测试仅在磁盘临时目录恢复标准 registry 文件名。21 个生产 Go 文件、`go.mod`、`go.sum`、20 个手写对象的内容和两个 golden JSON 均未修改。参考生成器只读取仓库内的合成 fixture，不再接受外部 registry 路径；变更前后生成的两个参考区和 PTR JSON 字节一致。

所有测试、benchmark 和内存测量只使用合成数据。registry 审计固定检查 20 个对象，异常或数量不符直接失败。内存测试保留大小两组及 DNSSEC 开关，较大组额外生成 2048 个 domain object。原来由真实输入覆盖的无 NS 委派、RPSL 注释及续行，改由独立合成用例覆盖。所有源码仍有同名测试文件，共 21 对。

本轮证据目录为 `/home/lantian/.cache/ai-agent/coredns-dn42/evidence/module-zip-synthetic.s55kTD`，下文称 `$v`。Go 官方 `golang.org/x/mod/zip.CreateFromDir` 在变更前实际报告 4 条冒号路径错误，变更后可生成模块 zip。测试代理版本 `v0.0.0-fixturetest` 仅存在于隔离的本地 file proxy，不是远端 tag。通过 `go get` 下载该 zip，不使用 `replace`，并从下载的模块构建 CoreDNS v1.15.0。

完整验证分别在当前仓库和只读的模块下载目录执行，设置 `COREDNS_BINARY="$v/coredns-final"`、`REFERENCE_BINARY="$HOME/.cache/ai-agent/coredns-dn42/coredns-baseline"`、`REFERENCE_DIR="$v/reference-after"`，不需要外部 registry。为检查旧输入开关不再生效，`DN42_REGISTRY` 故意指向不存在的测试目录。命令为：

```sh
export TMPDIR="$HOME/.cache/ai-agent/coredns-dn42/tmp"
export GOTMPDIR="$TMPDIR"
GOMAXPROCS=2 go test -p 2 -race -timeout=10m -count=1 -json -coverprofile=... ./...
GOMAXPROCS=2 go vet ./...
GOMAXPROCS=2 go test -run '^$' -bench BenchmarkQueries -benchmem -benchtime=100x -count=1 .
```

实际结果、源码与二进制 SHA256 见 `$v/verification-final.json`、`$v/source-hashes-final.json`；逐项输出为 `$v/repo-final/`、`$v/downloaded-final/`，构建模块信息为 `$v/binary-modules-final.txt`。模块 zip 检查器、代理输入、下载日志和参考生成日志也保留在该目录。性能结果仅描述合成输入，不沿用下文真实 registry 的旧测量值。

UNKNOWN（本地验证阶段）：当时尚未发布修复，未验证官方 Go proxy 和远端 VCS；本地 file proxy 验证不冒充远端验证。发布后的下载结果单独保存在本轮证据目录。

以下为历史验证记录，其中真实 registry 测试和外部 registry 输入已经移除；旧命令和旧性能数据不是当前验证结果。

## 测试与源文件一一对应（历史快照）

**21** 个生产 Go 文件均有对应的同名 `*_test.go`，共 **21** 个测试文件，无孤立的聚合测试文件。原来的混合模式、存储失败和独立 wire 测试按目标文件拆分，公共夹具及跨模块集成测试归入 `dn42_test.go`。完整映射见 `/home/lantian/.cache/ai-agent/coredns-dn42/evidence/test-layout/audit.json`。

先运行原测试，再用同样的真实 CoreDNS、参考区和 registry 运行重组后的测试。顶层测试由 **24** 个变为 **40** 个；前后失败均为 **0**、跳过均为 **0**，语句覆盖率均为 **86.0%**。race 和 vet 均通过。Go AST 审计核对原有 **110** 处断言、**156** 个 if 条件和 **49** 行拆分表数据（31 个查询、11 个存储失败、7 个独立 wire 模式），全部保留；只增加一条缺失模式的保护断言。

本轮 **21** 个生产 Go 文件内容完全未变，复用经源码哈希核对的 `coredns-mode-layout` 二进制（SHA256 `95cdf5790fc95b9ebcac35c7ae3c313ea8fd7156d55ac3f40bf682bc72bf2a0f`），没有把未重建的二进制称为新构建。验证命令为 `go test -race -json -count=1 ./...`、`go vet ./...`，以及设置相同集成环境变量后的 `go test -timeout=10m -json -count=1 -coverprofile=... .`。实际输出为该目录的 `before-unit.jsonl`、`before.jsonl`、`after-unit.jsonl`、`after.jsonl`、`vet.log`、`coverage.txt`。以下各节属于重组前的历史快照。

## 每模式一个文件（历史快照）

`dn42_*.go` 已严格限定为七个文件，每个文件恰有一个模式 handler：

```text
dn42_forward.go
dn42_ipv4_reverse.go
dn42_ipv6_reverse.go
dn42_telephony.go
dn42_asn.go
dn42_origin.go
dn42_origin6.go
```

配置移到 `setup.go`；共享代码移到 `address.go`、`delegation.go`、`txt.go`、`reverse.go`、`origin.go`。`dn42_test.go` 仅重命名为 `query_test.go`，内容未变。registry 的七个文件未改动，没有增加函数或修改函数体。

本轮证据位于 `/home/lantian/.cache/ai-agent/coredns-dn42/evidence/mode-layout/`。重新构建二进制 `coredns-mode-layout` 后，按下文相同命令执行 race、vet 和完整测试，将 `COREDNS_BINARY` 和 `EVIDENCE_DIR` 指向本轮产物。实际结果为 **24** 个顶层测试通过，失败 **0**、跳过 **0**；单元覆盖率 **85.3%**，完整覆盖率 **86.0%**。包含真实 UDP/TCP、七个独立模式、组合配置、DNSSEC 签名校验、registry 审计和进程内存采样；未重跑 benchmark。

逐文件哈希核对了测试、fixture、参考生成器、依赖和 registry 源文件，共 **41** 个文件内容未变，测试按重命名映射比较。源码清单共 **55** 个文件，`mode-layout/source.sha256` 的 SHA256 为：

```text
13f671a5b0a73719dd85de0ef6e95ef5adbc689c94b14eb216fbfa08bcd9df3e
```

`/home/lantian/.cache/ai-agent/coredns-dn42/coredns-mode-layout` 的 SHA256 为：

```text
95cdf5790fc95b9ebcac35c7ae3c313ea8fd7156d55ac3f40bf682bc72bf2a0f
```

日志、覆盖率和布局检查见该目录的 `build.log`、`unit.log`、`vet.log`、`verification.log`、`coverage.txt`、`summary.json`。构建工作副本已清理，保留二进制与证据；未提交、推送或部署。下面各节是此前布局的历史记录，不作为当前路径或当前性能结论。

## Registry 与请求职责拆分（历史快照）

本轮保持 `package dn42`，只调整代码职责，不改变查询策略或依赖：

- `registry_reader.go` 负责文件读取和增量扫描，`registry_objects.go` 负责字段和文件命名校验。
- `registry_asn.go`、`registry_origin.go` 负责 ASN、路由查找及相关字段验证。
- `registry_forward.go`、`registry_delegation.go` 负责委派和存在性查找，`registry_nameserver.go` 负责 nameserver 解析和地址查找。
- `dn42.go`、`dn42_*.go` 保留配置、查询名解析、模式 handler、权威响应链和 RR 构造。原 `dn42_registry.go`、`dn42_glue.go` 已拆分移走。

本节 `$work` 为 `/home/lantian/.cache/ai-agent/coredns-dn42`，当前证据目录为 `$work/evidence/registry-layout/`。本轮实际执行 `go test -race -count=1 -coverprofile=... ./...`、`go vet ./...`，重新生成并编译 CoreDNS v1.15.0，在指定新二进制、参考二进制和真实 registry 后执行完整 `go test -timeout=10m -count=1 -v -coverprofile=... .`。环境变量及工具链与后文所列命令相同，`COREDNS_BINARY` 改为 `$work/coredns-registry-layout`，`EVIDENCE_DIR` 改为本轮证据目录。

结果为 **24** 个顶层测试通过，失败 **0**、跳过 **0**；race 检查和 vet 通过。单元语句覆盖率 **85.3%**，完整覆盖率 **86.0%**。完整执行包含 UDP/TCP、七种独立模式、组合模式、DNSSEC 签名校验、真实 registry 审计及进程内存采样；原有一条真实 registry `DS without NS` 仍由审计记录，不代表数据全部合法。本轮未重新运行 benchmark，后文性能表属于上一轮快照。

测试、fixture、参考生成器和依赖文件共 **34** 个，前后 SHA256 变化 **0**。当前源码清单 `registry-layout/source.sha256` 共 **51** 个文件，其 SHA256 为：

```text
ba454964d992b43ca2f753f59e3579ea7588239b93d1b96a03b6fdf490955327
```

新二进制及 SHA256：

```text
/home/lantian/.cache/ai-agent/coredns-dn42/coredns-registry-layout
6f201925397e2d607abe32d1ba2d661f4518a740d01f7db319f2d1fd22394afc
```

实际输出见该目录的 `build.log`、`unit.log`、`vet.log`、`verification.log`、`coverage.txt`、`binary-modules.txt`、`summary.json`。本轮构建工作副本为 `$work/registry-layout-upstream`，完成后删除；保留新二进制和证据。未提交、推送或部署。生产表现仍为 UNKNOWN。

## 以下为上一轮验证的历史快照

以下源码位置、二进制哈希、覆盖率和性能数字对应本轮重组之前的代码，不代表当前布局；原实现文件保存在 `registry-layout/before-source/`。历史二进制和证据保留原路径，不覆盖为本轮产物。

## 版本和产物

证据目录为 `/home/lantian/.cache/ai-agent/coredns-dn42/evidence/`，下文称 `$evidence`；其父目录称 `$work`。结果来自最终 `dn42_*.go` 拆分后的代码，不沿用拆分前的测量值。

| 输入 | 标识 |
| --- | --- |
| CoreDNS latest release | `v1.15.0`，GitHub 响应保存在 `coredns-release.json` |
| CoreDNS 源码 | `a6fde3fe339c6ec848447e11cc9796be8c97b4e0` |
| Go / Caddy / miekg/dns | `go1.27.4` / `v1.1.4` / `v1.1.73` |
| 参考脚本 | `/home/lantian/Projects/ltnet-scripts`，`7e28617b2a90ccb4ab01cee01b6a8f4770de007a` |
| 真实 registry | `/home/lantian/Projects/dn42-registry`，`fc7d3dadc535a9cb0f75df4bfdf769f0d7e2f27e` |
| 测试主机 | NixOS，Linux `7.3.7-lantian-cachy`，linux/amd64，Intel i7-11800H，GOMAXPROCS=16 |

参考脚本和真实 registry 最后检查均无工作树改动。独立 CoreDNS 构建目录来自 Go module cache 的可写副本，不是带 Git 元数据的 clone；源码身份由 `upstream-origin.json` 中的 Origin、模块 checksum 和 `go.sum` 核对。最终模块及编译参数见 `binary-modules.txt`，构建用模块文件见 `upstream-go.mod`、`upstream-go.sum`。

当前插件仓库没有可报告的实现 commit。`source.sha256` 列出源文件、测试和 fixture 的逐文件 SHA256；该清单自身的 SHA256 为：

```text
50d4d8fb698d920643a83474d372b4fdb4a92994f2fb7b0ecfd562b9ed99f0a4
```

保留的二进制及 SHA256：

```text
$work/coredns
2233131e5a18f0dc4c7cc556f9297e8e4a3040b075e4d73cda09e4ad05e57e67
$work/coredns-baseline
b8c707c8c2dccbec3ad6f78698edf1bb02ddb8aa0a7eba5c826b36d7313edb00
$work/coredns-before-refactor
c0b2d6d215376d8f620a933da55421b445011610ffcfa948fdb83fbead6d4a82
```

`coredns-baseline` 不含本插件，用于参考生成区；`coredns-before-refactor` 是拆分前的集成二进制。实际精简构建只启用 root、bind、pprof、errors、cache、dnssec、dn42、file。执行顺序保存于 `plugin.cfg`、`zdirectives.go`、`zplugin.go`，并保留 `plugins.txt`。

## 查询类型拆分

- `dn42.go:24` 的 `handleQuery` 只按模式选择 handler。
- `dn42_forward.go:11` 处理正向委派和地址，`dn42_reverse.go:15`、`:19` 分别接收 IPv4、IPv6 反向查询。
- `dn42_telephony.go:12` 处理号码转换，`dn42_asn.go:23` 处理 ASN。
- `dn42_origin.go:10`、`:14` 分别接收 IPv4、IPv6 LPM 查询，复用地址族无关的匹配逻辑。
- 共享委派选择、glue、字段读取、TXT 编码分别保留在对应的 `dn42_*.go` 文件。不新增缓存或后台任务。

反向名称解析复用 CoreDNS `dnsutil.ExtractAddressFromReverse`（`dn42_address.go:13`），边界展开复用 `go-cidr/cidr.Subnet`（`dn42_reverse.go:58`），查询状态复用 `request.Request`。名称和 RR 处理继续使用 CoreDNS、miekg/dns；切片倒序及 origin 去重改用标准库 `slices`。保留 registry 特有的有界字段读取器。

拆分前后核对 31 个测试及 fixture 文件的 SHA256，变化 **0**。基准和 golden 未放宽；拆分前日志另存为 `verification-pre-refactor.log`、`bench-*-pre-refactor.log`，逐文件标识见 `pre-refactor.sha256`。

## 实际执行

所有后续 Go 命令使用磁盘临时目录：

```sh
export TMPDIR=$HOME/.cache/ai-agent/coredns-dn42/tmp
export GOTMPDIR=$TMPDIR
work=$HOME/.cache/ai-agent/coredns-dn42
```

先用 README 中的 Nix/Python 命令调用参考脚本原函数，生成参考区，再运行同一 wire harness 写入 golden：

```sh
REFERENCE_BINARY="$work/coredns-baseline" REFERENCE_DIR="$work/evidence" \
REFERENCE_OUT="$PWD/testdata/reference.json" go test -count=1 -run TestReferenceWire -v .
```

最终代码实际执行的核心命令：

```sh
go test -race -count=1 -coverprofile="$work/evidence/unit.cover" ./...
go vet ./...
(cd "$work/upstream" && go build -trimpath -o ../coredns .)
COREDNS_BINARY="$work/coredns" REFERENCE_BINARY="$work/coredns-baseline" \
REFERENCE_DIR="$work/evidence" DN42_REGISTRY="$PWD/../dn42-registry" \
EVIDENCE_DIR="$work/evidence" \
go test -timeout=10m -count=1 -v -coverprofile="$work/evidence/combined.cover" .
go test -run '^$' -bench BenchmarkQueries -benchmem -benchtime=1000x -count=3 .
DN42_REGISTRY="$PWD/../dn42-registry" \
go test -run '^$' -bench BenchmarkQueries -benchmem -benchtime=100x -count=3 .
```

- `unit.log`：race 检查通过，语句覆盖率 **85.1%**。未设置集成输入的测试在这次执行中跳过，不算集成覆盖。
- `vet.log`：退出码 0，无诊断。
- `verification.log`：**24** 个顶层测试通过，失败 **0**，跳过 **0**，语句覆盖率 **85.8%**。完整逐函数结果见 `coverage.txt`。
- 参考 harness 实际运行 **90** 次 UDP/TCP 查询，即 45 个问题各运行两种传输。组合模式分别执行无签名和 DNSSEC 查询；七种独立模式另有逐模式 UDP/TCP 执行。

| 覆盖项 | 实际测试入口 |
| --- | --- |
| 七种模式、命中/缺失/错误类型 | `dn42_test.go:44`、`wire_test.go:130`、`:202` |
| 配置冲突、最长 base、同 base、顺序、根 base | `dn42_test.go:101`、`:127`、`namespace_test.go:12`、`:30` |
| 前缀、RFC2317、IPv6 非对齐边界、origin 边界 | `edge_test.go:18`、`namespace_test.go:46` |
| glue、registry-sync、父 cut 和 DS | `edge_test.go:74`、`dn42_test.go:44`、`wire_test.go:130` |
| 外部 SOA/NS、静态正向和 alias、多个 server block、错误 provider | `config_wire_test.go:12`、`edge_test.go:199`、`dn42_test.go:220` |
| 权限、损坏、限额、原地更新、并发消失、FD 释放 | `dn42_test.go:173`、`:253`、`edge_test.go:110`、`:156`、`storage_test.go:13`、`:44`、`:83` |
| DNSKEY、正向 RRSIG、委派 DS/无 DS 证明、SOA/NSEC 签名 | `wire_test.go:130`，通过生成密钥的公钥执行 `RRSIG.Verify` |

参考区实测的获准差异仍成立：wildcard 区对 `172.20.0.200` 不回退；重叠 `/17`、`/18` 返回混合 TXT；`/25` 网络和广播地址缺 CNAME。新实现按 LPM 和完整 RFC2317 地址范围回答。同 owner 的 IPv6 `/33`、`/36` 合并 NS 与参考区一致。

DNSSEC 使用内置 NSEC black lies。验证的是实际 RRSIG 和否定证明生成，不是从根信任锚开始的递归验证。原始 wire 应答见 `verification.log`，参考应答见 `reference.log` 和 `testdata/reference.json`。

## 输入审计

固定 fixture 共 **20** 个对象。真实 registry 共 **15637** 个对象：

| 类型 | 数量 | 审计异常 |
| --- | ---: | ---: |
| dns | 1569 | 0 |
| inetnum | 2880 | 0 |
| inet6num | 2786 | 1 |
| telephony | 90 | 0 |
| aut-num | 2836 | 0 |
| route | 2685 | 0 |
| route6 | 2791 | 0 |

`inet6num/fda1:e6:d507::_48` 为 **DS without NS**，未修改源数据。审计测试会记录异常，不以测试退出码 0 代表全部 registry 数据合法。全部 route/route6 文件的文件名、前缀和 origin 校验已运行；这不是对全部真实对象逐个进行 wire 查询。证据为 `verification.log` 中的 `TestRealRegistryAudit`。

## 内存与延迟

实际进程使用回环 UDP，串行并发数 **1**；每类查询 **100** 次，每个进程累计 **400** 次。response cache **关闭**，DNSSEC signature cache 容量 **128**。heap 在强制 GC 后采样，RSS 来自该进程 `/proc/<pid>/status`。fixture 使用一个根 zone，真实输入使用四个 zone，因此不能把两组内存差直接解释成 registry 索引大小。

| 输入 / DNSSEC | 启动 HeapAlloc B | 400 次后 B | 启动 RSS KiB | 400 次后 KiB |
| --- | ---: | ---: | ---: | ---: |
| fixture / 关闭 | 1403800 | 1377832 | 32044 | 31340 |
| fixture / 开启 | 1421840 | 1437968 | 29132 | 31240 |
| registry / 关闭 | 1412112 | 1413424 | 29544 | 32328 |
| registry / 开启 | 1443728 | 1447632 | 30176 | 33320 |

以下为实际 UDP 往返延迟，单位 ms，格式为 **mean / p95**：

| 输入 / DNSSEC | ASN 命中 | IPv4 LPM | 正向缺失 | glue 扫描 |
| --- | ---: | ---: | ---: | ---: |
| fixture / 关闭 | 0.112 / 0.158 | 0.175 / 0.297 | 0.300 / 0.533 | 0.281 / 0.535 |
| fixture / 开启 | 0.125 / 0.233 | 0.199 / 0.422 | 0.368 / 0.623 | 0.276 / 0.556 |
| registry / 关闭 | 0.111 / 0.202 | 0.156 / 0.302 | 107.930 / 155.694 | 53.273 / 117.413 |
| registry / 开启 | 0.135 / 0.204 | 0.184 / 0.380 | 107.640 / 157.134 | 54.420 / 117.539 |

Go benchmark 为进程内请求，不含 UDP 和签名。下表是三次执行的逐列中位数；fixture 每次 1000 次，真实输入每次 100 次：

| 输入 / 查询 | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| fixture / ASN | 29714 | 8256 | 103 |
| fixture / LPM | 83555 | 15112 | 250 |
| fixture / miss | 303193 | 54478 | 452 |
| fixture / glue | 218413 | 39170 | 476 |
| registry / ASN | 35344 | 8795 | 115 |
| registry / LPM | 71416 | 15076 | 244 |
| registry / miss | 108883444 | 19872934 | 144336 |
| registry / glue | 53352261 | 9706284 | 64085 |

拆分前真实 IPv4 LPM 为 241 allocs/op，当前为 244；复用反向解析工具增加了这条路径的临时分配。这里不声称性能提升。扫描仍有明显代价：真实正向 miss 每次分配约 19.9 MB、耗时约 108 ms；这是降低常驻索引内存的取舍，不适合据此宣称高 QPS。

原始数据保留在 `memory-final.log`、`real-*-signed-*-*.heap.txt`、对应 `.status`、`bench-fixture.log`、`bench-registry.log`、`final-metadata.json`。这些是当前测试主机上的结果，不是生产硬件验收。

## 清理、偏差与 UNKNOWN

保留上述三个二进制和整个 evidence 目录；集成构建工作副本已删除，临时目录剩余文件 0，存活测试进程 0，参考仓库字节码文件 0。清理和 46 个源文件哈希的复核结果见 `cleanup.json`，证据目录校验清单为 `SHA256SUMS`。未部署、未操作现有服务、未提交或推送。

早期 Python 导入曾在参考仓库生成 8 个 `__pycache__` 字节码文件，已删除并禁止后续生成；早期 Go 命令未显式指定临时目录，后续命令全部切到磁盘目录。这两项不能追溯称为全程符合原限制。

UNKNOWN：

- 生产环境、目标硬件、长期内存、冷文件缓存、并发吞吐和故障文件系统 I/O 表现未测试。5 秒上下文不能打断已阻塞的内核 I/O。
- 未测试完整 CoreDNS 默认插件集或任意外部权威 provider 组合；实际 provider 为 `file`，另用测试 handler 检验错误应答。
- 未对全部真实 registry 对象逐个做 wire/DNSSEC 查询，未建立完整递归验证环境。
- 覆盖率不是 100%；未执行路径不算覆盖，详情见 `coverage.txt`。
