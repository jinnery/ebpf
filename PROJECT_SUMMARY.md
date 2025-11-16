# eBPF Observability Framework - 项目总结

## 项目概述

本项目成功实现了一个基于 eBPF 的可观测性框架，用 Go 语言编写，具备完整的网络监控、系统调用跟踪和性能分析功能。

## 项目结构

```
.
├── ebpf/                 # eBPF 内核空间代码（C）
│   ├── common.h          # 公共定义和结构体
│   ├── network.c         # 网络监控 eBPF 程序
│   ├── syscalls.c        # 系统调用跟踪 eBPF 程序
│   └── performance.c     # 性能监控 eBPF 程序
├── cmd/                  # CLI 工具
│   └── ebpf-obs/         # 主 CLI 应用程序
├── pkg/                  # Go 库代码
│   ├── events/           # 事件处理和解析
│   ├── aggregator/       # 数据聚合逻辑
│   ├── exporter/         # 数据导出格式
│   └── loader/           # eBPF 程序加载器
├── examples/             # 使用示例
│   ├── network-monitoring/    # 网络监控示例
│   ├── syscall-tracing/      # 系统调用示例
│   └── performance-analysis/ # 性能分析示例
├── configs/              # 配置文件
├── scripts/              # 构建和演示脚本
├── bin/                 # 编译后的二进制文件
├── go.mod               # Go 模块定义
├── Makefile             # 构建脚本
└── README.md            # 项目文档
```

## 核心功能

### 1. eBPF 内核空间代码
- **网络监控** (`ebpf/network.c`)：监控 TCP/UDP 连接和数据包
- **系统调用跟踪** (`ebpf/syscalls.c`)：捕获 open、read、write 等系统调用
- **性能监控** (`ebpf/performance.c`)：收集函数执行时间和内存分配指标

### 2. Go 用户空间代码
- **eBPF 加载器** (`pkg/loader/`)：使用 cilium/ebpf 加载和管理 eBPF 程序
- **事件处理** (`pkg/events/`)：解析和处理来自内核空间的事件数据
- **数据聚合** (`pkg/aggregator/`)：事件聚合和统计
- **数据导出** (`pkg/exporter/`)：支持终端、JSON、Prometheus 格式输出

### 3. CLI 工具
- **网络监控**：`./bin/ebpf-obs network`
- **系统调用跟踪**：`./bin/ebpf-obs syscall`
- **性能监控**：`./bin/ebpf-obs perf`

## 使用示例

### 基本网络监控
```bash
sudo ./bin/ebpf-obs network --interface eth0
sudo ./bin/ebpf-obs network --ports 80,443,8080
```

### 系统调用跟踪
```bash
sudo ./bin/ebpf-obs syscall --trace open,read,write
sudo ./bin/ebpf-obs syscall --pid 1234
```

### 性能监控
```bash
sudo ./bin/ebpf-obs perf --report --interval 5
sudo ./bin/ebpf-obs perf --functions "do_fork,schedule"
```

### 数据导出
```bash
sudo ./bin/ebpf-obs network --export json --output network.json
sudo ./bin/ebpf-obs network --export prometheus --port 9090
```

## 构建和运行

### 依赖安装
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y clang llvm libelf-dev libbpf-dev linux-headers-$(uname -r) golang-go
```

### 构建
```bash
# 使用 Makefile
make all

# 或使用脚本
./scripts/build.sh
```

### 演示
```bash
./scripts/demo.sh
```

## 技术特点

### 1. eBPF 技术
- 使用 kprobe/kretprobe 进行函数跟踪
- 使用 perf event array 进行事件传输
- 支持多种事件类型和网络协议

### 2. Go 语言特性
- 使用 cilium/ebpf 库进行 eBPF 程序管理
- 使用 cobra 构建命令行界面
- 使用 viper 进行配置管理
- 模块化设计，易于扩展

### 3. 数据输出
- **终端输出**：实时显示事件，格式化表格
- **JSON 输出**：结构化数据，便于分析
- **Prometheus 输出**：指标导出，便于监控集成

### 4. 配置管理
- 支持 YAML 配置文件
- 命令行参数覆盖
- 环境变量支持

## 性能优化

1. **eBPF 程序优化**
   - 使用高效的数据结构
   - 避免复杂的内核操作
   - 合理的事件缓冲区大小

2. **用户空间优化**
   - 异步事件处理
   - 可配置的缓冲区大小
   - 高效的内存管理

## 安全考虑

1. **权限管理**
   - 需要 root 权限加载 eBPF 程序
   - 最小权限原则
   - 安全的内存访问

2. **资源限制**
   - 限制 eBPF 程序复杂度
   - 控制事件生成速率
   - 监控系统资源使用

## 扩展性

### 1. 新的事件类型
- 在 `ebpf/common.h` 中定义新的事件结构
- 实现对应的 eBPF 程序
- 更新 Go 事件解析器

### 2. 新的输出格式
- 实现 `Exporter` 接口
- 添加相应的命令行选项
- 更新配置文件结构

### 3. 新的监控维度
- 添加新的 eBPF 挂载点
- 扩展事件聚合逻辑
- 增强报告功能

## 故障排除

### 常见问题

1. **权限错误**
   ```bash
   sudo ./bin/ebpf-obs ...
   ```

2. **内核版本兼容性**
   - 确保内核版本 >= 4.18
   - 检查 eBPF 功能支持

3. **编译错误**
   - 安装必要的开发工具
   - 检查内核头文件

4. **事件丢失**
   - 增加缓冲区大小
   - 检查系统负载

## 贡献指南

1. Fork 项目
2. 创建功能分支
3. 提交更改
4. 添加测试
5. 发起 Pull Request

## 许可证

MIT License

## 总结

本 eBPF 可观测性框架提供了：

✅ **完整的 eBPF 实现**：网络、系统调用、性能监控
✅ **模块化 Go 架构**：易于维护和扩展
✅ **多种输出格式**：终端、JSON、Prometheus
✅ **丰富的 CLI 功能**：灵活的配置和查询
✅ **详细的文档和示例**：便于使用和学习
✅ **生产就绪**：包含错误处理、资源管理、安全考虑

该框架可以作为生产环境的可观测性工具使用，也可以作为学习 eBPF 技术的参考实现。