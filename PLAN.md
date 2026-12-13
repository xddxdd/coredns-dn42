# CoreDNS DN42 插件实现计划

## 当前范围

本文记录已确认的设计，不包含插件实现。所有测试、benchmark、内存测量及参考区生成只使用合成数据，禁止读取真实 registry、现网区数据或其快照。

项目已按要求删除旧文件和 Git 历史，并初始化为普通空仓库。旧仓库最后核对的提交为 `4e6980eb632a7426a74ec10f7d54ba8266f36584`，仅作为来源标识，不保留旧实现。

参考行为来自 `~/Projects/ltnet-scripts`，调查时的提交为 `7e28617b2a90ccb4ab01cee01b6a8f4770de007a`。实现前重新核对当前文件与提交，不覆盖该项目的改动。

实现目标如下：

- 从本地 DN42 registry 按请求生成记录，优先降低常驻 RAM，允许增加文件读取和查询延迟。
- 覆盖参考脚本的全部七类 DNS 服务，以独立选项选择。
- 支持同一 CoreDNS server block 中配置多个 `dn42` 实例，服务可以组合，也可以分开部署。
- 交给 CoreDNS 内置 `dnssec` 插件生成 RRSIG 和否定应答证明，不实现签名器。
- 不生成 SOA 或 zone apex NS。这些记录由 `file`、内联记录或其他插件提供。子域委派 NS 仍由本插件生成。
- 使用协议正确的应答、委派和否定应答，不盲目保留参考脚本的缺陷。

## 1. CoreDNS 版本与执行链

始终以实施时最新发布的 CoreDNS 为目标，不兼容旧仓库固定的 v1.10.1，也不将本机旧 checkout 当作最新上游。

调查时 GitHub latest release 为 v1.15.0；实施前重新查询并记录实际版本、源码提交和依赖版本。已核对该版本的以下机制：

- `plugin/dnssec/handler.go:41–46`：带 DO 的请求向后传递签名 ResponseWriter。
- `plugin/dnssec/responsewriter.go:20–35`：通过 `WriteMsg` 截获应答。
- `plugin/dnssec/dnssec.go:50–70`：处理委派 DS 签名或缺失 DS 的证明。
- `plugin/dnssec/dnssec.go:73–93`：否定应答要求 Authority 中只有一条 SOA，由插件添加签名和合成 NSEC。
- `plugin/pkg/nonwriter/nonwriter.go:8–20`：已有捕获应答而不写给客户端的工具。

版本化源码根地址为 `https://github.com/coredns/coredns/tree/v1.15.0`。实施时重新核对所选版本，不假定这些行号和行为永久不变。

编译后的关键执行顺序必须是：

```text
可选 CoreDNS cache → dnssec → dn42 dispatcher → 外部权威记录提供者
```

Corefile 的文本顺序不决定插件执行顺序。所有生成的应答通过上游传入的 `WriteMsg` 写回，不绕过响应处理链。

## 2. 配置与实例分派

拟定语法：

```corefile
example. {
    dn42 asn asn.example. {
        registry /srv/dn42/registry
    }
    dn42 origin origin.asn.example. {
        registry /srv/dn42/registry
    }
    dn42 origin6 origin6.asn.example. {
        registry /srv/dn42/registry
    }

    file /etc/coredns/example.zone
    dnssec {
        # 按实际部署配置签名密钥。
    }
}
```

每个 `dn42` 指令配置一种模式，必须显式提供完整 DNS base 和 registry 根目录。这里的 base 是 DNS 后缀，不是 HTTP URL。插件不自动拼接 `origin` 或 `origin6` 标签。

七种模式为：

```text
forward
ipv4-reverse
ipv6-reverse
telephony
asn
origin
origin6
```

分派规则：

1. Server block 的 zone 定义权威 apex；模式 base 只限定查询命名空间，不自动创建子 zone 或委派。
2. Base 必须位于 server block 的 zone 内。分别需要权威边界或密钥时，使用不同 server block。
3. 同一 server block 的重复配置收集到一个分派器。
4. 最长匹配 base 优先，与指令书写顺序无关。
5. 相同 base 下允许 `asn`、`origin`、`origin6` 共存，按查询名格式区分。
6. 拒绝有歧义的重复处理器；不以配置顺序解决冲突。
7. 在所有候选实例之间完成分派后，才判断记录是否存在。不能让先遇到的实例错误地返回 NXDOMAIN。
8. 最长 base 已选定后，不因其无数据而退到更短 base。
9. 所有 base 之外的查询交给后续插件；apex SOA/NS 查询交给外部记录提供者。

允许每个实例配置 TTL。默认委派模式为 600 秒，`asn`、`origin`、`origin6` 为 3600 秒，沿用参考脚本的记录 TTL。不提供 SOA、apex NS、SOA serial 或 SOA timers 配置。

## 3. 各模式的数据行为

| 模式 | 输入 | 查询与结果 |
| --- | --- | --- |
| `forward` | `data/dns` | 域名 NS/DS 委派，适当的 A/AAAA glue，registry-sync 地址转换 |
| `ipv4-reverse` | `data/inetnum` | IPv4 反向 NS/DS 委派，按需生成 RFC2317 CNAME |
| `ipv6-reverse` | `data/inet6num` | IPv6 反向 NS/DS 委派，支持非 nibble 对齐分配 |
| `telephony` | `data/telephony` | 将号码数字倒序作为 base 下的标签，返回 NS/DS 委派 |
| `asn` | `data/aut-num` | `AS<number>.<base>` 的 ASN 信息 TXT |
| `origin` | `data/route` | `<反序 IPv4>.<base>` 的最长前缀匹配 TXT |
| `origin6` | `data/route6` | `<反序 IPv6 nibbles>.<base>` 的最长前缀匹配 TXT |

具体要求：

- 委派记录的 owner 是实际委派名，不直接替换成任意查询名。
- 按 DNS zone cut 处理委派。不能把路由查询的 LPM 规则套到委派上，绕过已有父级委派。
- 正确区分 Answer、Authority、Additional、AA 和查询类型。
- 支持多条 NS、DS、地址与 origin，去重范围限定在当前应答。
- 处理显式 nameserver 地址及 `ipv4.registry-sync.dn42`、`ipv6.registry-sync.dn42` 编码。
- Glue 与直接地址查询遵守权威边界和委派语义，不凭来源位于 registry 就宣称对外部名称有权威。
- RFC2317 CNAME 按需计算，核对网络地址、广播地址、`/31`、`/32`，不照搬 `block.hosts()` 或 `/32` 的缺陷。
- 保留参考脚本的 TXT 字段格式、`ZZ`、默认 `DN42`、`1970-01-01` 以及描述转义和非 ASCII 替换规则。
- 不复制 `LESLIE-` 黑名单，也不新增过滤系统。

参考路径：

- `~/Projects/ltnet-scripts/lib/dn42/dn42.py:294–394`：委派与 nameserver 转换。
- `~/Projects/ltnet-scripts/lib/dn42/utils.py:9–120`：ASN 和 origin TXT。
- `~/Projects/ltnet-scripts/lib/common/ptr.py:5–43`：反向名字、前缀展开与 RFC2317。

## 4. Origin 最长前缀匹配

`origin` 和 `origin6` 实现 IP 地址到最具体注册路由的查询，而不是模拟生成区文件的 wildcard 树。

- 选择覆盖该地址的最长前缀。
- 返回该前缀的全部 origin，不混入较短前缀的 origin。
- 保留 TXT 中的实际前缀与其他字段。
- 不预先展开 IPv4 octet 或 IPv6 nibble 边界，不创建 wildcard 记录。

与参考脚本的已知语义差异：

1. 参考脚本可能把不同长度路由展开到同一个 wildcard owner，得到包含多个前缀的 TXT RRset；本插件只返回最长前缀。
2. 参考生成区中的更具体记录可能通过空非终端节点阻止较宽 wildcard 的回退；本插件按 IP 覆盖关系继续查找较短前缀。

这些差异已经获准。行为测试仍须先在同一 harness 下执行参考生成区，核对实际基线，不能只凭推断把差异判为代码缺陷。

## 5. 存储、并发与内存

Registry 由外部进程维护。插件只读当前目录，不要求不可变快照、固定 revision 或原子发布。

- 允许外部原地更新，允许单次应答读到混合 revision。
- 不调用 Git，不 fetch，不修改 registry，不启动 watcher 或后台同步任务。
- 不假定目录内容完整、格式永远有效或查询过程中保持不变。
- 在文件命名规则允许时推导候选路径并按需读取；其他情况使用增量扫描。
- 为寻找存放在其他 domain object 中的 glue，允许流式扫描，而不是建立全局 hostname 索引。
- 不预生成记录，不缓存整个对象图，不保留目录全量文件名，不设置插件私有记录缓存。
- 只保留配置、当前查询所需字段和应答 RRset，及时释放临时对象与文件描述符。
- 解析和文件访问须限制恶意查询导致的资源消耗；取消请求后停止不必要的扫描。
- 校验查询名和 registry 派生路径，不允许路径穿越。

CoreDNS 的 response cache 和 DNSSEC signature cache 由其各自配置管理。测量时分别报告，不能把它们的内存算作零，也不能用它们掩盖本插件的常驻索引。

## 6. 否定应答与外部 SOA/NS

本插件不构造 SOA 或 apex NS。外部提供者仍需能产生带 SOA 的权威否定应答。

处理流程：

1. 动态数据命中时直接生成正确的记录或委派。
2. 查询无动态答案且不是读取或解析故障时，用 CoreDNS 已有的 response-capture 工具调用后续权威提供者。
3. 保留后续提供者给出的合法正向答案。
4. 对否定应答复用其 SOA，不复制一套元数据配置。
5. 如果动态数据证明名称存在，包括空非终端节点，则将后续 NXDOMAIN 修正为 NODATA；真正不存在时保留 NXDOMAIN。
6. 最终通过原始上游 writer 写出，让内置 DNSSEC 插件添加 RRSIG 和否定证明。
7. 必需的下游权威否定应答支持缺失或无效时，返回 SERVFAIL，不构造无 SOA 的替代结果。

不存在的候选对象属于正常查询缺失。相关对象不可读、相关字段无效，或无法完成必要扫描时，返回 SERVFAIL，不伪装 NXDOMAIN、不返回残缺 RRset、不回退到陈旧数据。无关对象的损坏不应无条件使全部查询失败；扫描能否确定结果必须有明确测试。

## 7. 不包含的功能与操作

本次不实现：

- SOA、apex NS 或其配置管理。
- AXFR、IXFR、NOTIFY、动态 DNS 更新。
- 递归解析、自定义签名器或新的 DNSSEC 验证体系。
- Git 同步、snapshot 发布、全局 glue 索引或插件私有缓存。
- ROA、recursor 配置和其他非 DNS 应答输出。
- NeoNetwork 等其他数据源的同步插件。

实现与文档修改限定在本仓库。`~/Projects/ltnet-scripts` 和本机 CoreDNS checkout 只作只读参考；集成构建使用独立工作目录。

不部署，不修改现有服务，不提交或推送 Git。只有获得单独授权才执行这些操作。

## 8. 实施顺序与交付

1. 重新检查仓库状态、项目规则、参考源码及最新 CoreDNS release；通过合成 fixture 核对 registry 文件命名和内容。
2. 先建立参考行为基线，再编写精简的字段解析和按请求文件读取逻辑。
3. 实现配置收集、最长 base 分派、七种模式及同 base 的 ASN 查询组合。
4. 接入后续权威记录提供者和标准 ResponseWriter 链，验证 DNSSEC 兼容性。
5. 完成单元、并发、集成和内存测量，修复发现的问题。
6. 更新 `README.md`，记录配置、编译顺序、SOA/NS 外部依赖、兼容性差异和实测限制。结束前复查项目规则是否需要随实际开发流程补充。

核心实现由主代理完成，不将实现交给模型子代理。保持实现精简，优先复用 CoreDNS 自带工具，不为一次性逻辑建立不必要的抽象。

## 9. 验证与证据

### 单元与行为覆盖

- 七种模式的正常命中、缺失、重复字段、大小写和错误查询类型。
- IPv4/IPv6 边界、非对齐前缀、RFC2317、重叠路由、多 origin、telephony 数字转换。
- Glue、registry-sync、委派 owner、zone cut、DS 和不同查询类型。
- 最长 base、同 base 组合、配置顺序无关性、冲突拒绝、多个 server block。
- 外部 SOA/NS 查询、静态正向记录、NXDOMAIN、NODATA、空非终端节点。
- 相关文件不可读、畸形字段、更新期间消失、目录扫描失败与并发查询。
- 外部权威 provider 缺失或配置错误时的显式失败。

对实际输出或 wire format 的兼容性断言，先在参考生成区上运行相同 harness。明确区分已批准的差异与缺陷，不放宽测试或硬编码值使检查通过。

### 集成

使用实施时最新 CoreDNS 的新构建二进制，在隔离的本地非特权端口启动测试进程，不接管系统 DNS 或操作现有服务。

实际执行并保存：

- UDP 和 TCP 查询。
- 每个模式独立配置和多个实例组合配置。
- 外部 SOA/NS 提供者的真实响应。
- 未签名应答及启用内置 DNSSEC 后的 RRSIG、DNSKEY 和否定证明。
- 子域委派、有 DS 和无 DS 的路径。

验收要求是内置 DNSSEC 能处理插件应答并生成所需签名，不额外要求建立完整递归验证基础设施。

### 内存与性能

使用固定手写 fixture 和程序生成的较大合成 registry，分别报告：

- 查询 allocations/op、分配字节、heap 和进程 RSS。
- 启动后及重复查询后的常驻内存。
- 无签名和启用 DNSSEC 后的内存差异。
- 代表性命中、失败、LPM 和 glue 扫描的实测延迟。
- 测试环境、并发数、样本数、输入规模及 CoreDNS cache 设置。

不虚构 RAM 或 QPS 门槛，不用估算替代实际目标环境测量。若只能执行 fixture 或当前测试主机测量，明确限定结论，不宣称生产目标硬件性能已验证。

### 可审计交付与清理

报告精确命令、文件路径、源码 revision、构建二进制与关键产物 SHA256、实际运行过的覆盖范围及结果。未执行、不可达或缺乏证据的部分列入 `UNKNOWN`，不标为通过。

较大临时数据、合成 registry 和构建目录放在 `~/.cache/ai-agent/`，不放进 `/tmp`。测试结束后终止测试进程并清理临时工作目录，保留报告中明确指定的证据产物。构建和工具环境遵守 NixOS 的 Nix 优先规则。

## 当前 UNKNOWN

- 实施时最新 CoreDNS release、最终模块和 Go 工具链版本。
- 合成 fixture 和生成数据的对象数量、异常数据与边界覆盖。
- 新插件的应答、签名、内存和延迟实测结果。
- 生产环境行为与目标硬件性能。

以上均未因规划或清空仓库而得到验证。
