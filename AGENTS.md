# 项目规则

## 范围

实现依据 `PLAN.md`，使用实施时最新发布的 CoreDNS。核心实现由主代理完成；子代理只做只读调查和审查。

只修改本仓库。`~/Projects/ltnet-scripts` 和已有 CoreDNS checkout 只读。所有测试、benchmark、内存测量和参考区生成只使用手写或程序生成的合成数据，禁止读取真实 registry、现网区数据或其快照，不接受外部 registry 测试输入。参考 Python 导入必须禁止写入字节码。提交、推送和部署需要单独授权。

## 结构

- `registry_*.go` 负责 registry 读取、解析、校验和查找；生产文件 `dn42_*.go`（不含 `*_test.go`）严格限定为七个模式文件，一种模式一个文件，不放配置或通用工具。入口保留 `dn42.go`，保持同一个 Go package。
- `registry_reader.go` 提供有界文件读取和增量扫描；`registry_objects.go` 校验对象和文件命名；`registry_asn.go`、`registry_origin.go` 查找 ASN 和路由。
- `registry_forward.go`、`registry_delegation.go` 查找委派和存在性，`registry_nameserver.go` 解析和查找 nameserver 地址。
- 七个模式文件为 `dn42_forward.go`、`dn42_ipv4_reverse.go`、`dn42_ipv6_reverse.go`、`dn42_telephony.go`、`dn42_asn.go`、`dn42_origin.go`、`dn42_origin6.go`。
- `setup.go` 收集配置；`address.go`、`delegation.go`、`txt.go` 保留共享 DNS 逻辑；`reverse.go`、`origin.go` 复用地址族无关的模式处理。公共测试夹具和端到端测试放在 `dn42_test.go`。优先复用 CoreDNS、miekg/dns、go-cidr 和标准库。
- 每个生产 Go 文件对应同名的 `*_test.go`，例如 `registry_reader.go` 对应 `registry_reader_test.go`；模式测试也按此规则命名。不要保留无对应源文件的聚合测试文件。`testdata/` 和 `tests/reference.py` 保存合成数据的参考行为基线。fixture 文件名用 `~` 编码 IPv6 的 `:`，Go 和 Python 测试仅在临时目录恢复标准 registry 文件名；不得修改生产解析器以适应 fixture 编码。仓库路径必须兼容 Go module zip。
- `README.md` 记录使用方式，`REPORT.md` 记录实际执行证据和 UNKNOWN。

不引入 registry 常驻索引、私有记录缓存、同步任务、SOA/apex NS 生成器或自定义签名器。数据错误不得伪装成 NXDOMAIN 或返回残缺 RRset。

## 验证

至少执行 `go test -race -count=1 ./...` 和 `go vet ./...`。完整验证还须按 README 指定实际 CoreDNS 二进制和合成数据生成的参考区；registry 由测试自行构造。环境变量未提供而跳过的测试不算覆盖。先用相同 harness 测量参考输出，再判断兼容性差异。

构建和较大临时数据放到 `~/.cache/ai-agent/`；显式设置磁盘上的 `TMPDIR`、`GOTMPDIR`。只在随机回环非特权端口启动测试进程，结束后关闭进程并清理工作目录。保留报告明确引用的证据产物，不操作现有 DNS 服务。
