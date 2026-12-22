# kura-networking
Eclipse Kura™ Networking addon

Bundle list（以 `bundles/pom.xml` 为准，2026-11-29 核对）：

* org.eclipse.kura.core.net
* org.eclipse.kura.net.admin.firewall
* org.eclipse.kura.nm
* org.eclipse.kura.linux.net
* org.eclipse.kura.net.configuration
* org.eclipse.kura.rest.network.configuration.provider
* org.eclipse.kura.rest.network.status.provider
* org.eclipse.kura.linux.systemd.provider
* org.eclipse.kura.network.threat.manager
* org.eclipse.kura.firewall.agent（YOFC：经独立 agent 的防火墙事务与已确认规则，IPv4/IPv6）
* org.eclipse.kura.management.bridge（YOFC：Kura ↔ 独立 agent 的本机桥接、身份续期、NM 已确认配置）
* org.eclipse.kura.netplan（YOFC：显式 Netplan 原型，不进入默认 networking 包）

## YOFC 现状（2026-11-29 核对）

- **方向（2026-11-05 用户核定）**：保留 NetworkManager 作为系统网络后端；Kura 不装 agent 也完整可用，独立 Rust agent 只在其上增加远程与故障管理。不再默认迁移 Netplan 或删除 NM；已实现的 Netplan 代码、持久状态与证据保留，不自动切换现网。合同见 `../kura-management-console/docs/management-network-nm-decision-20261105.md`。
- **三个发行入口**（`pom.xml`）：
  - `distrib/` → `kura-networking` deb：NM + linux.net + 防火墙 + threat manager + 网络 REST。依赖 `kura-core (>= 6.0.0~, << 7.0.0~)` 及 Core 提供的 `kura-core-firewall-initialize-v1`（Pre-Depends）、`-forwarding-v1`、`-boot-step-v1`、`-boot-forwarding-v1`、`kura-core-networking-unit-v2` 能力包，以及 network-manager、bind9、dnsmasq-base、DHCP 客户端、iptables、modemmanager 等系统包。
  - DNS 由 BIND 提供。Core 的 `kura-dhcp.service` 使用 `dnsmasq-base` 中的程序和单独的 `port=0` 配置。旧环境应同时升级已安装的 Core 和 Networking，核实全局 `dnsmasq.service` 的用途及依赖后再处理。保留管理员配置的服务，详见 Core 仓库的 `kura/distrib/docs/dns-dhcp-upgrade.md`。
  - `distrib-firewall/` → `kura-firewall-only` deb，与 `kura-networking` 互斥（见下节）。
  - `distrib-netplan/`（仅 `netplan-package` profile）→ `kura-networking-netplan` deb：2026-11-01 的显式原型入口，自 2026-11-05 起不是默认方向，见其 `README.md`。
- **旧 NM 策略迁移**：历史包曾把 `/etc/NetworkManager/conf.d/99-kura-nm.conf` 作为普通载荷，升级时的保留/分流流程见 `distrib/README-legacy-nm-policy.md`。
- **Rust 有线网络方案**（已标注被替代）：`docs/rust-netplan-wired-plan.md`。
- **快照前提**：`kura-firewall-only` 的 `preinst` 拒绝加密快照（非明文 XML 即失败）；`kura-networking` 在 upgrade 时不读写用户快照。见工作空间根 `AGENTS.md` § Kura 快照系统。
- 验收记录与任务台账在父工作空间知识库（`.obsidian-knowledge/`），本仓库不重复维护。

## Installing networking vs firewall-only

`kura-networking` and `kura-firewall-only` are mutually exclusive — both
control files declare `Conflicts:` against the other. Install one of them on
top of the other to swap; the previous package is removed automatically and
the event is recorded in `/var/log/kura-install.log`, e.g.:

```
2026-05-18T12:02:43+07:00 [kura-firewall-only preinst] kura-networking was removed seconds ago — apt Conflicts swap.
```

**Always use `apt install ./<pkg>.deb`**, not `dpkg -i`:

| Command | Behavior |
| --- | --- |
| `sudo apt install ./kura-firewall-only_*.deb` | apt resolves `Conflicts:` and removes the previously installed package automatically. The new package's preinst runs and writes the swap entry to `/var/log/kura-install.log`. |
| `sudo dpkg -i kura-firewall-only_*.deb` | dpkg refuses with `dpkg: regarding ...: kura-firewall-only conflicts with kura-networking`. preinst is **not** executed and no swap log is written. Recover with `sudo apt -f install` or by first purging the other package by hand. |

