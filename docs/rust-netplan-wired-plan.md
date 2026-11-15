# Rust 有线网络改造方案入口

**2026-11-05 已被新方向替代：用户选择保留 NM 为系统网络后端，Kura 独立使用，agent 增加远程/故障管理。** 下文 Netplan 方案及已做原型为历史，保留代码与现场，不继续默认迁移或移除 NM。当前权威入口为 [NM方向核定](../../kura-management-console/docs/management-network-nm-decision-20261105.md)。

2026-10-31：本方案已统一到
[YOFC Kura 管理体系完整改造方案](../../kura-management-console/docs/management-redesign-plan.md)。

当前确定的架构是：

- `kura-management-console` 包含 Rust/Axum/Tonic 中心与 React + TypeScript 前端。
- 独立 Rust `kura-management-agent` 与中心通过 gRPC 双向流、Protobuf、mTLS 通信；不再以 MQTT/旧 JSON 信封作为新协议约束。
- Kura 保留网络/防火墙管理接口，通过 Unix domain socket 调用 agent；在线配置/快照由本机桥接调用 OSGi 服务。
- Ubuntu Server 24.04+ 使用 Netplan + systemd-networkd，仅管理有线；第二阶段迁入 nftables。
- agent 提供独立系统控制及离线恢复，普通卸载保留快照、密钥与用户数据。

网络事务、Netplan 文件所有权、Kura 快照协调、防火墙、离线恢复、D-Bus/NM 依赖清理、
安装模式和验收矩阵分别见完整方案第 7–12、15 节。
完整范围重新估算为 **117–177 人日；加约 20% 缓冲后 141–213 人日**，见第 14 节。
旧的 74–110 人日不包含中心 Rust、React 及新协议全面重写，已不再作为总量。

旧文件已在本轮项目整合备份中保存，避免在两个仓库同时维护相互矛盾的架构与估算。
本入口的更新不表示新架构已实现或完成运行验收。
