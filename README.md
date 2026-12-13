# inition 项目

inition 是一套 Linux 主机初始化与加固脚本，包含防火墙、Fail2ban、SSH 端口迁移、内核参数、Swap 和时区管理。

`inition.sh` 是可直接使用的构建产物，`Linux_tools.sh` 是配套的 SSH 与 Netplan 助手。`inition-review.sh` 和 `inition-hardening.sh` 是主脚本的构建输入。

## 构建与校验

在本目录运行：

```bash
sha256sum -c SHA256SUMS
python3 build-inition.py
bash -n inition.sh
bash -n Linux_tools.sh
sha256sum -c SHA256SUMS
```

## 使用

将 `inition.sh` 与 `Linux_tools.sh` 一起安装到 `/root/inition-work/`，然后以 root 身份执行 `bash /root/inition-work/inition.sh`。`bash /root/inition-work/inition.sh --help` 可查看命令行选项。

交互菜单的“全部执行”和“修改 SSH 端口”都会询问新端口。迁移期间临时保留新旧端口。从新端口登录后，在回滚期限内运行 `bash /root/inition-work/inition.sh --confirm-firewall`。确认成功后只保留所选 SSH 端口，防火墙和 fail2ban 同步更新。

建议先在测试机上预览防火墙变更，再在有控制台访问权限的主机上应用。

```bash
sudo bash /root/inition-work/inition.sh --dry-run --non-interactive --modules firewall
```
