# 更新日志

## v0.1.50

相比 `v0.1.40`：

- 新增无指纹 HTTPS 面板公钥发现辅助接口（`DiscoverPanelKey`），简化后量子节点登记流程。
- 完善 `agenttransport` 后量子会话复用、握手容量与并发回收机制，补齐反代 429/5xx、时钟偏移、HTTP/2 Watchdog 及客池淘汰边界。
- 在 `InstallationObservation` 中新增 `PanelUpgradeReadiness` 节点升级就绪状态上报字段。
- 扩展 `VacuumDatabase` 管理契约，新增 `traffic_evidence` 与 `deferred` 字段。

下游应用应固定本版标签指向的完整提交，配套 Agent `1.3.0`、Web `1.5.0` 和主控 `2.5.0`。

[完整变更：v0.1.40 → v0.1.50](https://github.com/r11234567/komari-proto/compare/v0.1.40...v0.1.50)

## v0.1.40

相比 `v0.1.38`（主控 `2.4.8-fix2` 使用的版本）：

- 新增 Agent 专用控制面传输及 ML-DSA-65 签名契约，覆盖节点登记、续期、控制消息和迁移时的原节点绑定。专用入口使用 TLS 1.3、HTTP/2 和 X25519MLKEM768，支持同源部署。
- 新增 v2 诊断证据格式，使用 X-Wing HPKE 加密和 ML-DSA-65 回执，并保留 v1 读取与验签。
- 新增插件任务、Agent 诊断与分级执行协议，支持目标授权、作业流续接、临时文件范围、网络策略及超时状态。同步更新 Go 和 TypeScript 生成代码。

下游应用应固定本版标签指向的完整提交。部署请配套 Agent `1.2.100`、Web `1.4.40` 和主控 `2.4.10`。启用 v2 证据归档前请保留 v1 回执公钥和原离线解密密钥。

[完整变更：v0.1.38 → v0.1.40](https://github.com/r11234567/komari-proto/compare/v0.1.38...v0.1.40)

## v0.1.39

相比 `v0.1.38`：

- 新增 Agent 专用 TLS 传输配置和校验，要求 TLS 1.3、HTTP/2、X25519MLKEM768 混合密钥交换以及由指定 CA 签发的 ML-DSA-65 证书链。
- 新增 ML-DSA-65 签名支持，更新登记、续期及控制面契约和 Go、TypeScript 客户端。审批端可读取迁移所锁定的节点和公钥算法。
- 新增 v2 诊断证据格式，使用 X-Wing HPKE 加密及 ML-DSA-65 回执；保留 v1 读取与验签入口。更新 Go 工具链和协议依赖。

### 迁移建议

下游应用应按正式标签对应的完整提交固定子模块，同时使用本版提供的生成客户端和仓库锁定的 Go 工具链。部署请配套 Agent `1.2.99`、Web `1.4.39` 和主控 `2.4.9`，按[主控迁移指南](https://github.com/r11234567/komari/blob/2ef228c26b51b746bc291e0b204b1fee80b8409d/docs/agent-post-quantum.md)分批启用。使用证据归档的部署应保留原 v1 回执公钥和离线解密密钥。

[完整变更：v0.1.38 → v0.1.39](https://github.com/r11234567/komari-proto/compare/v0.1.38...v0.1.39)

## v0.1.38

相比上次正式发布 `v0.1.30`：

- **流量协议**：明确计费账本与观测窗口的覆盖范围；新增分段小时汇总、进程归因、本机 TCP／Unix 交换、容器路径、对端取证和各采集项状态。
- **节点授权**：补齐签名的特权配置和操作交付、本机 root 授权、临时 SSH 的防火墙诊断，以及需本机授权的 QGA 审计与事件上报。
- **账户与工作台**：加入注册审批、凭据持有证明、Passkey／TOTP 与敏感操作验证，完善终端和远程文件操作的 Connect 契约。
- **发布**：`contracts.tar.gz` 同时提供协议源文件和生成的 Go／TypeScript 客户端；用 `SHA256SUMS` 校验。下游按标签对应的完整提交固定子模块。

[完整变更：v0.1.30 → v0.1.38](https://github.com/r11234567/komari-proto/compare/v0.1.30...v0.1.38)
