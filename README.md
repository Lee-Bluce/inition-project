# inition 项目

inition 是一套 Linux 主机初始化与加固脚本，包含防火墙、Fail2ban、SSH 端口迁移、内核参数、Swap 和时区管理。

## 快速开始

在 Linux 上克隆仓库并打开交互菜单。

```bash
git clone https://github.com/Lee-Bluce/inition-project.git
cd inition-project
sudo ./inition
```

查看帮助、系统状态或预览防火墙变更。

```bash
./inition --help
./inition network --help
sudo ./inition --status
sudo ./inition --dry-run --non-interactive --modules firewall
```

交互菜单的“全部执行”和“修改 SSH 端口”都会询问新端口。迁移期间临时保留新旧端口。从新端口成功登录后，在回滚期限内运行 `sudo ./inition --confirm-firewall`。确认成功后只保留所选 SSH 端口，防火墙和 Fail2ban 同步更新。

## 项目结构

- `inition` 是统一命令入口。
- `runtime/` 存放已构建的主脚本和 SSH、Netplan 助手。
- `build/` 存放主脚本的构建输入和 Python 构建脚本。

## 构建与校验

```bash
python3 build/build-inition.py
bash -n inition
bash -n runtime/inition.sh
bash -n runtime/Linux_tools.sh
sha256sum -c SHA256SUMS
```
