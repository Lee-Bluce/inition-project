# inition 项目

inition 是一套 Linux 主机初始化与加固脚本，包含防火墙、Fail2ban、SSH 端口迁移、内核参数、Swap 和时区管理。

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

交互菜单的“全部执行”和“修改 SSH 端口”都会询问新端口。迁移期间临时保留新旧端口。从新端口成功登录后，在回滚期限内运行 `/opt/inition/inition --confirm-firewall`。确认成功后只保留所选 SSH 端口，防火墙和 Fail2ban 同步更新。

## 项目结构

- `inition` 是统一命令入口。
- `install.sh` 提供免 Git 安装入口。
- `runtime/` 存放已构建的主脚本和 SSH、Netplan 助手。
- `build/` 存放主脚本的构建输入和 Python 构建脚本。

## 构建与校验

```bash
python3 build/build-inition.py
bash -n inition
bash -n install.sh
bash -n runtime/inition.sh
bash -n runtime/Linux_tools.sh
sha256sum -c SHA256SUMS
```
