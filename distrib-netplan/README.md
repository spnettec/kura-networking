# Netplan 适配发行入口

> **状态（2026-11-05 起）**：本入口不再是默认方向。用户核定保留 NetworkManager 作为系统网络后端，不再默认迁移 Netplan 或删除 NM（合同见 `../../kura-management-console/docs/management-network-nm-decision-20261105.md`）。本模块、已实现代码、持久状态与证据保留，不自动切换现网；下文是 2026-11-01 的原型构建与验证记录，其验证结果不能当作 NM 方向已验。

2026-11-01。在本仓库执行：

```sh
mvn -B -Pnetplan-package -pl distrib-netplan package \
  -Dmaven.repo.local=/Users/heyoulin/.m2/repository
```

实际包为 `target/kura-networking-netplan_*.deb`，Architecture 为 all。
本次最终验证版本为 `3.0.0~netplan3`，可通过 `-Dnetplan.package.version=...` 指定。
这是显式原型入口；旧默认 networking/firewall 包与模块保留，不用于 Netplan 安装。

只包含五个 OSGi bundle：management.bridge、netplan、net.configuration 公共模型、network configuration/status REST。
每个 bundle 的真实 symbolic name 都被校验，额外/重复/缺失项拒绝组装。
公共模型仍由本 sibling 提供；不把 networking 实现反向加入核心 monorepo。
安装路径为 `/opt/eclipse/kura/siblings/networking-netplan/{4s,5s}`，root 拥有。
核心 launcher 读取固定注册顺序并在每次启动拒绝 NM、linux.net、旧 firewall/threat writer 并存。

依赖 `kura-core-netplan`、Netplan 与 systemd；没有 NM、ModemManager、iptables、DHCP server 等依赖。
包内没有网络接管/回退脚本、snapshot 修改脚本或 NM 配置文件。
安装不启服、不自动授权接口；升级/卸载前只停止 `kura-netplan.service`，已有系统网络配置保持原值。
独立 Rust agent 的安装、UID/socket 授权及接口交接需另行明确完成，不能仅安装适配包就认为已受管。

本次 Ubuntu 24.04 arm64 dpkg 生命周期使用实际包；完整原 GWT/REST 与此发行组合的业务回归仍 pending。
详见 console `docs/phase2-netplan-package-validation-20261101.md`，不以开发运行集或 test-only owner 替代正式包验收。
