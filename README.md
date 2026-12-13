# inition 项目

inition 是一套 Linux 主机初始化与加固脚本，包含防火墙、Fail2ban、SSH 端口迁移、内核参数、Swap 和时区管理。`bandwhich` 与 `tcping` 随项目发布，运行时只使用项目文件和发行版软件源。

## 快速开始

在 Linux 服务器的 root 终端中，任选一条命令下载并打开交互菜单。只需已有 `curl` 或 `wget`，无需安装 Git 或 Python。

```bash
inition_installer=$(curl -fsSL https://raw.githubusercontent.com/Lee-Bluce/inition-project/main/install.sh) && bash -c "$inition_installer"
```

```bash
inition_installer=$(wget -qO- https://raw.githubusercontent.com/Lee-Bluce/inition-project/main/install.sh) && bash -c "$inition_installer"
```

使用 sudo 的账号可以把命令末尾的 `bash -c` 改为 `sudo bash -c`。脚本安装到 `/opt/inition`。再次运行同一条命令会使用已有安装。也可直接运行 `/opt/inition/inition` 打开菜单。

查看帮助、系统状态或预览防火墙变更。

```bash
/opt/inition/inition --help
/opt/inition/inition network --help
/opt/inition/inition --status
/opt/inition/inition --dry-run --non-interactive --modules firewall
```

交互菜单的“全部执行”和“修改 SSH 端口”都会询问新端口，也可运行 `sudo /opt/inition/inition network --ssh-port 12748`。脚本直接用新端口替换旧监听，验证后更新 IPv4、IPv6 防火墙和已启用的 Fail2ban。已有 SSH 会话通常会保持，新登录只使用新端口。改端口无需倒计时或二次确认。单独应用防火墙时仍使用 `--confirm-firewall`。

## 项目结构

- `inition` 是统一命令入口。
- `install.sh` 提供免 Git 安装入口。
- `runtime/` 存放已构建的主脚本和 SSH、Netplan 助手。
- `build/` 存放主脚本的构建输入和 Python 构建脚本。
- `assets/source/` 保存上游源码归档与其中的许可证。`assets/linux-amd64/` 保存上游发布的 Linux x86_64 静态构建。安装时校验 SHA256，其他架构跳过这两个工具。

内置工具使用 bandwhich v0.23.1 和 tcping v2.8.0 的上游发布版。[bandwhich](https://github.com/imsnif/bandwhich/releases/tag/v0.23.1) · [tcping](https://github.com/pouriyajamshidi/tcping/releases/tag/v2.8.0)

Debian 13 使用 Fail2ban 的 `nftables` 动作。脚本会补齐 `nft` 依赖，并分别检查 SSH jail 的 IPv4 和 IPv6 封禁集合及对应规则。Debian 13 上 `iptables` 本身就是 `iptables-nft`，与 `nft` 共用同一个内核 `nf_tables` 规则集，因此不存在两套防火墙；脚本也不会切换到 `iptables-legacy`。若检测到 `nftables.service` 被启用（它会 `flush ruleset` 清空 Fail2ban 规则），脚本会拒绝执行并提示先停用。

## 构建与校验

```bash
python3 build/build-inition.py
bash -n inition
bash -n install.sh
bash -n runtime/inition.sh
bash -n runtime/Linux_tools.sh
sha256sum -c SHA256SUMS
```
