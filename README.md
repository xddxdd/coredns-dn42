# coredns-dn42

从本地 DN42 registry 按请求读取记录的 CoreDNS 插件。没有常驻 registry 索引、预生成记录、私有记录缓存或同步进程。以较多文件读取和较高扫描延迟换取较低的常驻内存。

目标版本为 CoreDNS **v1.15.0**，最低 Go **1.26.0**；本次使用 Go **1.27.4**。实际测试数据、版本、二进制标识和限制见 [`REPORT.md`](REPORT.md)。不包含部署工具。

## 配置

```corefile
dn42. {
    dn42 forward dn42. {
        registry /srv/dn42/registry
    }
    dn42 telephony tel.dn42. {
        registry /srv/dn42/registry
    }
    dn42 asn asn.dn42. {
        registry /srv/dn42/registry
    }
    dn42 origin origin.asn.dn42. {
        registry /srv/dn42/registry
    }
    dn42 origin6 origin6.asn.dn42. {
        registry /srv/dn42/registry
        ttl 3600
    }
    file /etc/coredns/dn42.zone
    dnssec {
        key file /etc/coredns/Kdn42
    }
}

20.172.in-addr.arpa. {
    dn42 ipv4-reverse 20.172.in-addr.arpa. {
        registry /srv/dn42/registry
    }
    file /etc/coredns/20.172.zone
}

d.f.ip6.arpa. {
    dn42 ipv6-reverse d.f.ip6.arpa. {
        registry /srv/dn42/registry
    }
    file /etc/coredns/d.f.zone
}
```

每条指令选择一个模式。`registry` 必须是绝对路径，目录下应有 `data/<对象类型>`；`base` 必须是带结尾点的完整 DNS 名，且位于 server block 的某个 zone 内。所有名称比较不区分大小写。插件不自动添加 `origin` 或 `origin6` 标签。

| 模式 | 对象目录 | 查询 |
| --- | --- | --- |
| `forward` | `data/dns` | 注册域的 NS/DS 委派，以及边界允许的 nameserver 地址 |
| `ipv4-reverse` | `data/inetnum` | 标准 `in-addr.arpa` 下的委派及 RFC2317 CNAME |
| `ipv6-reverse` | `data/inet6num` | 标准 `ip6.arpa` 下的委派，展开非 nibble 对齐边界 |
| `telephony` | `data/telephony` | `+1234` → `4.3.2.1.<base>` 委派 |
| `asn` | `data/aut-num` | `AS4242420001.<base>` 的 TXT |
| `origin` | `data/route` | `1.0.20.172.<base>` 对应 IPv4 地址的 LPM TXT |
| `origin6` | `data/route6` | 32 个反序 IPv6 nibble 标签对应地址的 LPM TXT |

`ttl` 为 0–4294967295 的秒数。委派模式默认 600，TXT 模式默认 3600。反向模式的 base 限定标准反向名称范围，不把这些名称重新挂到自定义后缀。

一个 server block 中的全部实例收集为一个分派器。最长 base 优先，不因未命中回退到短 base。相同 base 只允许 `asn`、`origin`、`origin6` 三种不同模式组合，按名称格式分派；其他重复或冲突配置拒绝启动。base 不创建独立 zone，较短 base 中已有的父委派仍会阻止对子域的权威回答。

## 外部 SOA、NS 和 DNSSEC

本插件不生成 SOA 或 zone apex NS，也没有这些元数据的配置项。必须由后续权威插件提供，例如 `file`。最小区文件如下，其他 zone 应替换 `$ORIGIN`。

```zone
$ORIGIN dn42.
$TTL 600
@ IN SOA ns.example. hostmaster.example. 1 14400 3600 1209600 600
@ IN NS ns.example.
```

动态未命中时，用 CoreDNS `nonwriter` 捕获下游应答。保留下游合法正向答案；否定应答必须是权威应答，带一条 owner 等于 server zone apex 的 SOA。动态数据证明名称或空非终端节点存在时，将 NXDOMAIN 修正为 NODATA。必要 provider 缺失、拒答或 SOA 不合要求时返回 SERVFAIL，不自行补 SOA。

子域委派的 NS 在 Authority，AA 清除。DO 请求可以带 DS，直接在 cut 查询 DS 则由父区权威回答。缺失 DS 使用外部 SOA。Additional 仅加入 cut 内的 nameserver 地址；cut 下的 glue 名称不会因为 registry 提供了地址就成为权威 A/AAAA 答案。可流式扫描其他 domain object 补全地址和 glue。

所有应答都通过调用方的 `WriteMsg` 返回，交给 CoreDNS 内置 `dnssec`。编译顺序必须满足：

```text
可选 cache → dnssec → dn42 → file / 其他权威 provider
```

Corefile 文本顺序不决定执行顺序。内置 DNSSEC 使用 NSEC black lies，带 DO 的否定应答可能成为带 NSEC 的 NOERROR；不能据此声称完整递归验证已通过。本插件不实现签名器。

## 数据和兼容性

- 委派沿 DNS zone cut 查找，保留真实 owner，不做路由式 LPM。反向分配展开到同一 cut 时合并 NS/DS/glue。
- 支持重复 NS/DS/地址、多 origin，去重只发生在当前应答。registry-sync 的反序 IPv4/IPv6 编码和显式 nameserver 地址均可读取。
- RFC2317 在查询时计算。`/25` 等范围包含网络、广播地址；`/31` 的两个地址都有 CNAME；`/32` 是地址 owner 上的委派，不生成自指 CNAME。
- ASN TXT 保留 `ZZ`、默认 `DN42`、`1970-01-01`，连接多条描述，将非 ASCII 描述字符逐个替换为 `_`，正确转义 TXT。没有 `LESLIE-` 黑名单。
- origin 仅返回覆盖地址的最长前缀及其全部 origin。参考生成区的 wildcard 混合 RRset、空非终端节点阻断较宽 wildcard 回退不适用于这里。
- ASN、route 文件按 registry 的标准命名推导路径；反向分配、telephony、空非终端节点和跨对象 glue 使用增量扫描。route 文件名须为规范化网络地址，将 `/` 换成 `_`，IPv6 使用标准压缩形式。
- 允许 registry 原地更新和一次应答混合 revision。不调用 Git，不修改数据，不要求快照。不存在或读取中消失的候选对象视作未命中；相关损坏、不可读对象和无法完成的必要扫描返回 SERVFAIL。不保留旧记录兜底。
- 扫描只解析所需字段；能确定不相关的字段损坏不应拖垮其他答案。不可读文件不能被证明不含所需 glue 时仍会导致扫描失败。

每个对象最多 64 KiB，每次目录扫描最多 100000 项，每个实例在一次查询中的文件访问预算最多 100000 次，动态响应最多 1024 条 RR。请求使用最长 5 秒的取消上下文，在文件访问和扫描之间检查；它不能中断已经阻塞在内核中的文件系统 I/O。路径通过 `os.Root` 限定在 registry 内。没有 watcher、全量文件名列表或全局 hostname 索引。

不支持 AXFR、IXFR、NOTIFY、动态更新、递归查询、registry 同步、ROA 或其他数据源。

## 实现结构

Registry 操作和模式 handler 分开，保持同一个 Go package：

- `registry_*.go` 负责数据操作。`registry_reader.go` 读取和扫描文件，`registry_objects.go` 校验字段和命名，`registry_asn.go`、`registry_origin.go` 查找 ASN 和路由，`registry_forward.go`、`registry_delegation.go` 查找委派和存在性，`registry_nameserver.go` 解析及查找 nameserver 地址。
- `dn42_*.go` 只包含七个模式文件：`dn42_forward.go`、`dn42_ipv4_reverse.go`、`dn42_ipv6_reverse.go`、`dn42_telephony.go`、`dn42_asn.go`、`dn42_origin.go`、`dn42_origin6.go`。入口 `dn42.go` 通过 `handleQuery` 调用各模式 handler。
- 配置放在 `setup.go`，共享 DNS 逻辑放在 `address.go`、`delegation.go`、`txt.go`，地址族共用处理放在 `reverse.go`、`origin.go`。这些共享实现文件不使用 `dn42_` 前缀。

每个生产 Go 文件都有同名测试文件，例如 `dn42_asn.go` → `dn42_asn_test.go`、`registry_reader.go` → `registry_reader_test.go`。公共夹具和跨模块端到端测试归入入口对应的 `dn42_test.go`，不再使用 `edge_test.go`、`storage_test.go` 等无对应源文件的分类。

复用 CoreDNS 的 `request.Request`、`dnsutil.ExtractAddressFromReverse`、`nonwriter` 和 zone 匹配，使用 `go-cidr/cidr.Subnet` 展开边界，使用 miekg/dns 解析、编码和去重 RR，使用标准库 `netip`、`slices` 处理地址和切片。registry 特有字段读取及映射规则仍由本插件实现。

## 构建

当前模块名用于本地替换，不要求先发布远端仓库。使用独立目录，不修改已有 CoreDNS checkout。

```sh
repo=$PWD
work=$HOME/.cache/ai-agent/coredns-dn42-build
mkdir -p "$work/tmp"
export TMPDIR="$work/tmp" GOTMPDIR="$work/tmp"
git clone --depth 1 --branch v1.15.0 https://github.com/coredns/coredns.git "$work/upstream"
cd "$work/upstream"
go mod edit -replace github.com/xddxdd/coredns-dn42="$repo"
go mod edit -require github.com/xddxdd/coredns-dn42@v0.0.0
```

在 `plugin.cfg` 的 `dnssec:dnssec` 之后、所有权威 provider 之前加入：

```text
dn42:github.com/xddxdd/coredns-dn42
```

然后执行：

```sh
go generate
go build -trimpath -o "$work/coredns" .
"$work/coredns" -plugins
```

实施时应重新查询最新 release 并核对接口。本次的精简集成构建只编译 root、bind、pprof、errors、cache、dnssec、dn42、file，不代表已测试所有内置或外部插件组合。

## 验证

```sh
work=$HOME/.cache/ai-agent/coredns-dn42
mkdir -p "$work/tmp" "$work/evidence"
export TMPDIR="$work/tmp" GOTMPDIR="$work/tmp"
go test -race -count=1 ./...
go vet ./...
```

所有测试、benchmark 和内存测量只使用合成数据，不读取真实 registry 或现网区快照，也不接受外部 registry 测试输入。`testdata/registry` 保存 20 个手写对象，较大内存用例额外生成 2048 个 domain object。IPv6 fixture 文件名用 `~` 代替 `:`，避免 Go module zip 拒绝文件路径；测试和参考生成器在临时目录中恢复标准文件名，生产解析器不处理该编码。

未指定二进制和参考区时，相关集成测试会明确跳过，不能把这次执行称为完整验证。完整执行需要以下输入：

```sh
export COREDNS_BINARY="$work/coredns"
export REFERENCE_BINARY="$work/coredns-baseline"
export REFERENCE_DIR="$work/evidence"
export EVIDENCE_DIR="$work/evidence"
go test -timeout=10m -count=1 -v -coverprofile="$work/evidence/combined.cover" .
go test -run '^$' -bench BenchmarkQueries -benchmem -benchtime=100x -count=3 .
```

`REFERENCE_BINARY` 是同版本、不带 dn42 的 CoreDNS；参考区由只读调用 `~/Projects/ltnet-scripts` 的原函数产生。生成命令如下，NixOS 上通过 Nix 提供 PyYAML，不使用 pip：

```sh
nix shell --impure --expr 'let p = import <nixpkgs> {}; in p.python3.withPackages (ps: [ps.pyyaml])' \
  -c python3 tests/reference.py "$HOME/Projects/ltnet-scripts" "$work/evidence"
REFERENCE_OUT="$PWD/testdata/reference.json" go test -run TestReferenceWire -v .
cp "$work/evidence/ptr-reference.json" testdata/ptr-reference.json
```

先运行参考 harness，再评判行为差异；不要删除 golden 或放宽断言。`testdata/reference.json` 和 `testdata/ptr-reference.json` 是实际参考输出，不是插件生成的期望值。fixture 的 SOA serial 单独固定，不改动参考记录生成逻辑。生成器禁止向参考 checkout 写入 Python 字节码。

测试进程仅监听随机本地非特权端口，结束时关闭；不会接管系统 DNS。`TestProcessMemory` 额外启动仅监听回环地址的 pprof，以测量进程 heap 和 RSS；response cache 关闭，DNSSEC signature cache 容量 128。结果只适用于当前测试主机和输入，不代表生产性能。
