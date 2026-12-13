# inition v2.1 hardened implementations. Sourced by the assembled script.
CONFIG_FILE="${INITION_CONFIG:-/etc/inition.conf}"
STATE_DIR="${INITION_STATE_DIR:-/var/lib/inition}"
ROLLBACK_SECONDS=180
SYSCTL_PROFILE=balanced
IPV4_FORWARD=preserve
IPV6_FORWARD=preserve
LIMIT_NOFILE_SERVICES=()
LIMIT_NOFILE=65536
CUSTOM_TCP_PORTS=()
CUSTOM_UDP_PORTS=()
SSH_PORTS=()
RETIRED_SSH_PORTS=()
ZRAM_TEST_RAM_MB=""
TIMEZONE_OVERRIDE=""
MOD_EXTERNAL_SCRIPT=false
ACTION=apply
RESTORE_FAMILY=""
RESTORE_FILE=""
MODULES_OVERRIDE=""
INITION_SCRIPT="$(readlink -f "${BASH_SOURCE[0]}")"
DEFAULT_SSH_HELPER="${INITION_SCRIPT%/*}/Linux_tools.sh"

parse_args() {
    while (($#)); do
        case "$1" in
            --dry-run) DRY_RUN=true ;;
            --non-interactive) INTERACTIVE_MODE=false ;;
            --config) CONFIG_FILE="${2:?config path required}"; shift ;;
            --modules) MODULES_OVERRIDE="${2:?comma separated modules required}"; shift ;;
            --confirm-firewall) ACTION=confirm ;;
            --rollback-firewall) ACTION=rollback ;;
            --restore-owned) ACTION=restore-owned; RESTORE_FAMILY="${2:?family required}"; RESTORE_FILE="${3:?snapshot required}"; shift 2 ;;
            --status) ACTION=status ;;
            --uninstall) ACTION=uninstall ;;
            --help|-h) show_help; return ;;
            *) printf '未知参数：%s\n' "$1" >&2; return 2 ;;
        esac
        shift
    done
}

show_help() {
    cat <<'HELP'
inition v2.1：sudo ./inition [--non-interactive] [--dry-run]
  --config 文件         由 root 拥有的 Bash 配置文件，默认 /etc/inition.conf
  --modules 列表        tools,custom-tools,logging,firewall,fail2ban,sysctl,swap,timezone,update,ssh-port,subnets
  --confirm-firewall    在验证了新的 SSH 连接后提交待确认的防火墙
  --rollback-firewall   恢复保留的事务快照
  --status              查看实际系统状态
  --uninstall           仅移除自有的防火墙挂载与自有配置文件
防火墙变更在 180 秒内未独立确认将自动回滚。
所有项目脚本和自定义工具均随项目发布，不依赖未知下载地址。
HELP
    ACTION=help
}

load_config() {
    if [[ -f "$CONFIG_FILE" ]]; then
        [[ $(stat -c %u "$CONFIG_FILE") == 0 ]] || { echo '配置文件必须归 root 所有' >&2; return 1; }
        [[ -z $(find "$CONFIG_FILE" -perm /022 -print) ]] || { echo '配置文件可被组或其他用户写入' >&2; return 1; }
        source "$CONFIG_FILE"
    fi
    local p
    for p in "${OPEN_TCP_PORTS[@]}" "${MANAGEMENT_PORTS[@]}" "${FTP_PORTS[@]}" "${CUSTOM_TCP_PORTS[@]}" "${CUSTOM_UDP_PORTS[@]}"; do
        [[ "$p" =~ ^[0-9]+$ ]] && ((10#$p >= 1 && 10#$p <= 65535)) || { echo "无效端口：$p" >&2; return 1; }
    done
    [[ "$HIGH_PORT_START" =~ ^[0-9]+$ && "$HIGH_PORT_END" =~ ^[0-9]+$ ]] || return 1
    ((HIGH_PORT_START >= 1 && HIGH_PORT_END <= 65535 && HIGH_PORT_START <= HIGH_PORT_END)) || return 1
    [[ "$FTP_PASSIVE_RANGE" =~ ^[0-9]+:[0-9]+$ ]] || return 1
    [[ "$ROLLBACK_SECONDS" =~ ^[0-9]+$ ]] && ((ROLLBACK_SECONDS >= 60)) || return 1
    [[ "$DDOS_WINDOW" =~ ^[0-9]+$ && "$DDOS_THRESHOLD" =~ ^[0-9]+$ ]] || return 1
    ((DDOS_WINDOW > 0 && DDOS_THRESHOLD > 0 && DDOS_THRESHOLD <= 65535)) || return 1
    [[ "$SYSCTL_PROFILE" == balanced || "$SYSCTL_PROFILE" == proxy ]] || return 1
    [[ "$IPV4_FORWARD" =~ ^(preserve|0|1)$ && "$IPV6_FORWARD" =~ ^(preserve|0|1)$ ]] || return 1
    [[ "$LIMIT_NOFILE" =~ ^[0-9]+$ ]] && ((LIMIT_NOFILE >= 1024)) || return 1
    for p in "${LIMIT_NOFILE_SERVICES[@]}"; do
        [[ "$p" =~ ^[a-zA-Z0-9_.@-]+\.service$ ]] || return 1
    done
}

detect_ssh_port() {
    local ports p
    ports=$( { ss -H -lntp 2>/dev/null | awk '/"sshd"/ {n=split($4,a,":"); print a[n]}';
        if systemctl is-active --quiet ssh.socket; then
            systemctl show ssh.socket -p Listen --value | awk '$2=="(Stream)" {n=split($1,a,":"); print a[n]}'
        fi;
        /usr/sbin/sshd -T 2>/dev/null | awk '$1=="port" {print $2}';
        if [[ -n ${SSH_CONNECTION:-} ]]; then echo "${SSH_CONNECTION##* }"; fi;
        printf '%s\n' "${SSH_PORTS[@]}"; } | grep -E '^[0-9]+$' | sort -nu) || return 1
    SSH_PORTS=()
    while read -r p; do
        [[ -n "$p" ]] || continue
        ((p >= 1 && p <= 65535)) || return 1
        if [[ " $* " != *" $p "* && " ${RETIRED_SSH_PORTS[*]} " == *" $p "* ]]; then continue; fi
        SSH_PORTS+=("$p")
    done <<< "$ports"
    ((${#SSH_PORTS[@]})) || { log_error '未检测到已验证的 SSH 端口，拒绝修改防火墙'; return 1; }
    SSH_PORT="${SSH_PORTS[0]}"
    log_info "已保留 SSH 端口：${SSH_PORTS[*]}"
}

restore_owned() {
    local family="$1" snapshot="$2"
    [[ "$family" == 4 || "$family" == 6 ]] || return 1
    python3 - "$family" "$snapshot" <<'PY'
import subprocess,sys
family,snapshot=sys.argv[1:]
save='iptables-save' if family=='4' else 'ip6tables-save'
restore='iptables-restore' if family=='4' else 'ip6tables-restore'
def parse(text):
    result={}; table=None
    for line in text.splitlines():
        if line.startswith('*'): table=line[1:]; result[table]=[]
        elif line=='COMMIT': table=None
        elif table and line and not line.startswith('#'): result[table].append(line)
    return result
before=parse(open(snapshot).read())
live=parse(subprocess.check_output([save],text=True))
script=[]
for table in ('raw','filter'):
    old=before.get(table,[]); now=live.get(table,[])
    def chains(lines): return {l.split()[0][1:] for l in lines if l.startswith(':INITION_')}
    oldchains=chains(old); current=chains(now); union=oldchains|current
    if not union: continue
    script+=['*'+table]+[':'+c+' - [0:0]' for c in sorted(union)]
    script += [l.replace('-A ','-D ',1) for l in now if l.startswith('-A ') and not l.split()[1].startswith('INITION_') and any(t.startswith('INITION_') for t in l.split())]
    script += [l for l in old if l.startswith('-A INITION_')]
    script += [l for l in old if l.startswith('-A ') and not l.split()[1].startswith('INITION_') and any(t.startswith('INITION_') for t in l.split())]
    script += ['-X '+c for c in sorted(current-oldchains)]
    script+=['COMMIT']
if script:
    text='\n'.join(script)+'\n'
    subprocess.run([restore,'-w','10','--noflush','--test'],input=text,text=True,check=True)
    subprocess.run([restore,'-w','10','--noflush'],input=text,text=True,check=True)
PY
}

# Retain the selected backend. Do not stop/disable third party firewall services.
install_iptables_legacy() {
    if ! command -v iptables >/dev/null || ! command -v ip6tables >/dev/null; then
        install_packages iptables || return 1
    fi
    log_info "沿用现有防火墙后端：$(iptables --version)"
}
disable_system_firewalls() { log_info '未停止或禁用现有防火墙服务'; }
clean_existing_iptables() { log_info '不做全局清空：仅管理 INITION_* 链'; }
clean_existing_fail2ban() { log_info '保留现有 fail2ban 的 jail、过滤器、数据库与日志'; }
cleanup_backup() { log_info '事务备份保留在 /var/backups/inition'; }

fw_candidate() {
    local family="$1" output="$2"
    python3 - "$family" "$output" "$(declare -p SSH_PORTS OPEN_TCP_PORTS MANAGEMENT_PORTS FTP_PORTS CUSTOM_TCP_PORTS CUSTOM_UDP_PORTS)" \
        "${SSH_PORTS[*]}" "${OPEN_TCP_PORTS[*]}" "${MANAGEMENT_PORTS[*]}" "${FTP_PORTS[*]}" \
        "${CUSTOM_TCP_PORTS[*]}" "${CUSTOM_UDP_PORTS[*]}" "$FTP_PASSIVE_RANGE" "$HIGH_PORT_START:$HIGH_PORT_END" "$DDOS_WINDOW" "$DDOS_THRESHOLD" "${RETIRED_SSH_PORTS[*]}" <<'PY'
import subprocess,sys
family,out,_,ssh,tcp,mgmt,ftp,custom,udp,passive,high,window,threshold,retired=sys.argv[1:]
save='iptables-save' if family=='4' else 'ip6tables-save'
source=subprocess.check_output([save],text=True).splitlines()
tables={}; table=None
for line in source:
    if line.startswith('*'): table=line[1:]; tables[table]=[]
    elif line=='COMMIT': table=None
    elif table and line and not line.startswith('#'):
        if line.startswith(':INITION_') or any(x.startswith('INITION_') for x in line.split()): continue
        tables[table].append(line)
flt=tables.setdefault('filter',[':INPUT ACCEPT [0:0]',':FORWARD ACCEPT [0:0]',':OUTPUT ACCEPT [0:0]'])
raw=tables.setdefault('raw',[':PREROUTING ACCEPT [0:0]',':OUTPUT ACCEPT [0:0]'])
def insert_after_declarations(lines,hook):
    i=next((i for i,l in enumerate(lines) if l.startswith('-')),len(lines))
    # Never move ahead of third-party security rules, including F2B jumps.
    if hook.startswith('-A INPUT '): lines.append(hook)
    else: lines.insert(i,hook)
flt[:0]=[':INITION_INPUT - [0:0]',':INITION_SYN - [0:0]',':INITION_RATE - [0:0]']
insert_after_declarations(flt,'-A INPUT -j INITION_INPUT')
flt.extend(['-A INITION_SYN -p tcp --syn -m hashlimit --hashlimit-above 20/sec --hashlimit-burst 100 --hashlimit-mode srcip --hashlimit-name inition_syn -j DROP',
            '-A INITION_SYN -j RETURN',
            f'-A INITION_RATE -m recent --update --seconds {window} --hitcount {threshold} --name inition_rate --rsource -j DROP',
            '-A INITION_RATE -m recent --set --name inition_rate --rsource -j RETURN',
            '-A INITION_INPUT -i lo -j ACCEPT',
            '-A INITION_INPUT -m conntrack --ctstate INVALID -j DROP',
            '-A INITION_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'])
retired_ports = set(retired.split()) - set(ssh.split())
for port in sorted(retired_ports,key=int):
    flt.append(f'-A INITION_INPUT -p tcp --dport {port} -j DROP')
for port in sorted(set((ssh+' '+mgmt).split()) - retired_ports,key=int):
    for target in ('INITION_SYN','INITION_RATE'):
        flt.append(f'-A INITION_INPUT -p tcp --dport {port} -m conntrack --ctstate NEW -j {target}')
for port in sorted(set((ssh+' '+tcp+' '+mgmt+' '+ftp+' '+custom).split()) - retired_ports,key=int):
    flt.append(f'-A INITION_INPUT -p tcp --dport {port} -j ACCEPT')
for port in (passive,high): flt.append(f'-A INITION_INPUT -p tcp --dport {port} -j ACCEPT')
for port in sorted(set(udp.split()))+[high]: flt.append(f'-A INITION_INPUT -p udp --dport {port} -j ACCEPT')
flt.append('-A INITION_INPUT -p '+('icmp' if family=='4' else 'ipv6-icmp')+' -j ACCEPT')
flt.append('-A INITION_INPUT -j DROP')
raw.insert(0,':INITION_P0 - [0:0]')
insert_after_declarations(raw,'-A PREROUTING -j INITION_P0')
insert_after_declarations(raw,'-A OUTPUT -j INITION_P0')
for proto in ('tcp','udp'):
    for direction in ('--sport','--dport'):
        rule=f'-A INITION_P0 -p {proto} {direction} 0'
        raw.append(rule+' -m limit --limit 5/sec --limit-burst 10 -j LOG --log-prefix "PORT0_DROP: " --log-level 4')
        raw.append(rule+' -j DROP')
raw.append('-A INITION_P0 -j RETURN')
with open(out,'w') as f:
    for table,lines in tables.items(): f.write('*'+table+'\n'+'\n'.join(lines)+'\nCOMMIT\n')
# --noflush applies only our owned chains and hooks. No rewriting NAT/FORWARD
# or third-party chains, even if Docker/F2B change them during preparation.
with open(out+'.owned','w') as f:
    for table in ('raw','filter'):
        original=[]; active=False
        for line in source:
            if line=='*'+table: active=True; continue
            if line=='COMMIT': active=False
            if active and line.startswith('-A ') and any(t.startswith('INITION_') for t in line.split()):
                if not line.split()[1].startswith('INITION_'): original.append(line.replace('-A ','-D ',1))
        lines=tables[table]
        owned=[l for l in lines if l.startswith(':INITION_')]
        owned+=original
        owned += [l for l in lines if l.startswith('-A INITION_')]
        owned += [l for l in lines if l.startswith('-A ') and not l.split()[1].startswith('INITION_') and any(t.startswith('INITION_') for t in l.split())]
        f.write('*'+table+'\n'+'\n'.join(owned)+'\nCOMMIT\n')
PY
}

firewall_transaction() {
    if [[ "$DRY_RUN" == true ]]; then
        detect_ssh_port || return 1
        log_dry "保留后端/NAT/FORWARD；校验并原子应用自有 IPv4+IPv6 链；${ROLLBACK_SECONDS} 秒后自动回滚"
        return 0
    fi
    if [[ -e "$STATE_DIR/pending" ]]; then log_error '存在待确认的防火墙事务：请先确认或回滚'; return 1; fi
    if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
        log_error '检测到 UFW 已启用：需显式迁移，拒绝绕过'; return 1
    fi
    if systemctl is-active --quiet firewalld; then log_error '检测到 firewalld 已启用：需显式迁移'; return 1; fi
    # nftables.service 会在启动/停止时执行 flush ruleset，清空 inition 与 Fail2ban 的 nft 规则集。
    if systemctl is-active --quiet nftables 2>/dev/null || systemctl is-enabled --quiet nftables 2>/dev/null; then
        log_error '检测到 nftables.service 已启用：它会刷新整个 nft 规则集并与 inition、Fail2ban 冲突'
        log_error '请先执行 systemctl disable --now nftables 后再运行（本项目只需要 nft 命令，不需要该服务）'
        return 1
    fi
    install_iptables_legacy || return 1
    detect_ssh_port || return 1
    local txn id
    id="$(date +%Y%m%dT%H%M%S)-$$"
    txn="/var/backups/inition/$id"
    install -d -m 700 "$txn" "$STATE_DIR" || return 1
    if [[ -n ${NEW_SSH_PORT:-} ]]; then
        printf '%s\n' "$NEW_SSH_PORT" > "$txn/ssh-port" || return 1
        printf '%s\n' "${SSH_PORTS[@]}" > "$txn/ssh-ports" || return 1
        if [[ ${ADOPT_SSH_PORT:-false} == true ]]; then touch "$txn/ssh-adopt" || return 1; fi
    fi
    save_firewall_settings > "$txn/firewall.conf" || return 1
    iptables-save > "$txn/before.v4" || return 1
    ip6tables-save > "$txn/before.v6" || return 1
    install -m 700 "$INITION_SCRIPT" "$txn/inition-rollback-code.sh" || return 1
    local backend
    if iptables --version | grep -q nf_tables; then backend=nft; else backend=legacy; fi
    command -v "iptables-$backend-restore" > "$txn/restore4" || return 1
    command -v "ip6tables-$backend-restore" > "$txn/restore6" || return 1
    fw_candidate 4 "$txn/candidate.v4" || return 1
    fw_candidate 6 "$txn/candidate.v6" || return 1
    iptables-restore --test --noflush < "$txn/candidate.v4.owned" || return 1
    ip6tables-restore --test --noflush < "$txn/candidate.v6.owned" || return 1
    # [缺陷1] 明确的一致性断言：自定义端口/IPv4 与 IPv6 候选必须完全一致，
    # 一旦发现任一协议族缺失对应端口，立即中止事务，避免 IPv6 静默丢端口。
    local cp
    for cp in "${CUSTOM_TCP_PORTS[@]}"; do
        if [[ " ${RETIRED_SSH_PORTS[*]} " == *" $cp "* && " ${SSH_PORTS[*]} " != *" $cp "* ]]; then continue; fi
        grep -q -- "-p tcp --dport $cp -j ACCEPT" "$txn/candidate.v4.owned" && \
        grep -q -- "-p tcp --dport $cp -j ACCEPT" "$txn/candidate.v6.owned" || { log_error "自定义 TCP 端口 $cp 在 IPv4/IPv6 候选中不一致，已中止"; return 1; }
    done
    for cp in "${CUSTOM_UDP_PORTS[@]}"; do
        grep -q -- "-p udp --dport $cp -j ACCEPT" "$txn/candidate.v4.owned" && \
        grep -q -- "-p udp --dport $cp -j ACCEPT" "$txn/candidate.v6.owned" || { log_error "自定义 UDP 端口 $cp 在 IPv4/IPv6 候选中不一致，已中止"; return 1; }
    done
    log_info "IPv4/IPv6 端口一致性校验通过（自定义 TCP: ${CUSTOM_TCP_PORTS[*]:-无}；UDP: ${CUSTOM_UDP_PORTS[*]:-无}）"
    cat > "$txn/rollback.sh" <<EOF
#!/bin/bash
set -eu
exec 8> '$STATE_DIR/firewall.lock'
flock -x 8
test -f '$STATE_DIR/pending' || exit 0
test "\$(cat '$STATE_DIR/pending')" = '$txn' || exit 0
/bin/bash '$txn/inition-rollback-code.sh' --restore-owned 4 '$txn/before.v4'
/bin/bash '$txn/inition-rollback-code.sh' --restore-owned 6 '$txn/before.v6'
if [[ -x '$txn/restore-ssh.sh' ]]; then /bin/bash '$txn/restore-ssh.sh'; fi
if [[ -f '$txn/firewall-conf.changed' ]]; then
    if [[ -f '$txn/firewall-conf.before' ]]; then
        install -m 600 '$txn/firewall-conf.before' /etc/inition/firewall.conf
    else
        rm -f /etc/inition/firewall.conf
    fi
fi
rm -f '$STATE_DIR/pending'
echo "\$(date -Is) automatic/manual rollback $txn" >> '$STATE_DIR/transactions.log'
EOF
    chmod 700 "$txn/rollback.sh"
    echo "$txn" > "$STATE_DIR/pending"
    echo "inition-rollback-$id" > "$txn/unit"
    if ! systemd-run --quiet --timer-property=AccuracySec=1s --unit="$(cat "$txn/unit")" --on-active="${ROLLBACK_SECONDS}s" /bin/bash "$txn/rollback.sh"; then
        rm -f "$STATE_DIR/pending"; return 1
    fi
    if ! iptables-restore -w 10 --noflush < "$txn/candidate.v4.owned" || ! ip6tables-restore -w 10 --noflush < "$txn/candidate.v6.owned"; then
        /bin/bash "$txn/rollback.sh"; return 1
    fi
    if [[ -z ${NEW_SSH_PORT:-} ]]; then
        log_warn "防火墙待确认：请先测试新的 SSH 登录，然后运行：bash $INITION_SCRIPT --confirm-firewall"
    fi
    log_info "备份：$txn；${ROLLBACK_SECONDS} 秒后自动回滚。NAT 与 FORWARD 未改动。"
}

save_firewall_settings() {
    declare -p SSH_PORTS RETIRED_SSH_PORTS OPEN_TCP_PORTS MANAGEMENT_PORTS FTP_PORTS CUSTOM_TCP_PORTS CUSTOM_UDP_PORTS FTP_PASSIVE_RANGE HIGH_PORT_START HIGH_PORT_END DDOS_WINDOW DDOS_THRESHOLD | sed 's/^declare /declare -g /'
}

finalize_ssh_migration() {
    local txn=$1 port=$2 old
    source "$txn/firewall.conf" || return 1
    bash "${SSH_PORT_HELPER:-$DEFAULT_SSH_HELPER}" --finalize-ssh-listener "$port" "$txn" || return 1
    while read -r old; do
        [[ "$old" == "$port" || " ${RETIRED_SSH_PORTS[*]} " == *" $old "* ]] || RETIRED_SSH_PORTS+=("$old")
    done < "$txn/ssh-ports"
    SSH_PORTS=("$port")
    if systemctl is-active --quiet fail2ban; then
        touch "$txn/sshd-jail.changed" || return 1
        configure_fail2ban_after_external refresh-ports || return 1
    fi
    fw_candidate 4 "$txn/final.v4" && fw_candidate 6 "$txn/final.v6" &&
        iptables-restore --test --noflush < "$txn/final.v4.owned" &&
        ip6tables-restore --test --noflush < "$txn/final.v6.owned" &&
        iptables-restore -w 10 --noflush < "$txn/final.v4.owned" &&
        ip6tables-restore -w 10 --noflush < "$txn/final.v6.owned" || return 1
    save_firewall_settings > "$txn/firewall.final.conf"
}

confirm_firewall() (
    [[ "$DRY_RUN" != true ]] || { log_dry '确认待处理的防火墙事务'; return 0; }
    [[ -f "$STATE_DIR/pending" ]] || { log_error '没有待处理的事务'; return 1; }
    local txn
    txn=$(cat "$STATE_DIR/pending")
    exec 8> "$STATE_DIR/firewall.lock"
    flock -x 8 || return 1
    [[ -f "$STATE_DIR/pending" && $(cat "$STATE_DIR/pending") == "$txn" ]] || return 1
    local settings="$txn/firewall.conf" port connection=${SSH_CONNECTION:-}
    if [[ -f "$txn/ssh-port" ]]; then
        port=$(cat "$txn/ssh-port") || return 1
        [[ -f "$txn/ssh-ready" && ${connection##* } == "$port" ]] || {
            log_error '请在迁移完成后，从新 SSH 端口登录并确认'; return 1;
        }
        if ! finalize_ssh_migration "$txn" "$port"; then
            log_error '无法安全关闭旧 SSH 端口，正在回滚'
            exec 8>&-
            bash "$txn/rollback.sh"
            return 1
        fi
        settings="$txn/firewall.final.conf"
    fi
    # Persist only owned rules via our service, NOT a snapshot of Docker/F2B chains.
    install -d -m 755 /usr/local/libexec
    if [[ "$INITION_SCRIPT" != /usr/local/libexec/inition.sh ]]; then
        install -m 700 "$INITION_SCRIPT" /usr/local/libexec/inition.sh || return 1
    fi
    install -d -m 700 /etc/inition
    cat > /etc/systemd/system/inition-firewall.service <<'UNIT'
[Unit]
Description=inition owned firewall rules (preserve Docker and existing backend)
After=network-pre.target
Before=docker.service fail2ban.service
[Service]
Type=oneshot
ExecStart=/bin/bash /usr/local/libexec/inition.sh --boot-firewall --config /etc/inition/firewall.conf
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload || return 1
    systemctl enable inition-firewall.service || return 1
    if [[ -f /etc/inition/firewall.conf ]]; then
        cp -a /etc/inition/firewall.conf "$txn/firewall-conf.before" || return 1
    fi
    touch "$txn/firewall-conf.changed" || return 1
    if [[ -f "$settings" ]]; then
        install -m 600 "$settings" /etc/inition/firewall.conf || return 1
    else
        (umask 077; save_firewall_settings > /etc/inition/firewall.conf) || return 1
    fi
    echo "$txn" > "$STATE_DIR/last-transaction"
    rm -f "$STATE_DIR/pending"
    systemctl stop "$(cat "$txn/unit").timer" || true
    echo "$(date -Is) confirmed $txn" >> "$STATE_DIR/transactions.log"
    log_info '防火墙已提交；开机服务仅重建自有规则'
    if [[ -n ${port:-} ]]; then log_info "SSH 仅监听端口 $port，旧端口已关闭"; fi
)

boot_firewall() {
    install_iptables_legacy || return 1
    detect_ssh_port || return 1
    local d
    d=$(mktemp -d)
    fw_candidate 4 "$d/v4" && fw_candidate 6 "$d/v6" &&
        iptables-restore --test --noflush < "$d/v4.owned" && ip6tables-restore --test --noflush < "$d/v6.owned" &&
        iptables-restore -w 10 --noflush < "$d/v4.owned" && ip6tables-restore -w 10 --noflush < "$d/v6.owned"
    local rc=$?
    rm -f "$d/v4" "$d/v6" "$d/v4.owned" "$d/v6.owned"; rmdir "$d"
    return "$rc"
}

configure_basic_iptables() { firewall_transaction; }
configure_ipv6_firewall() { log_info 'IPv6 与 IPv4 在同一受保护事务中一起应用'; }
save_iptables() { log_info '仅在 --confirm-firewall 后持久化；不保存第三方动态规则'; }
backup_iptables() { log_info '快照在每个防火墙事务中自动创建'; }
rollback_iptables() {
    [[ "$DRY_RUN" != true ]] || { log_dry '恢复待处理的防火墙事务'; return 0; }
    [[ -f "$STATE_DIR/pending" ]] || return 1
    /bin/bash "$(cat "$STATE_DIR/pending")/rollback.sh"
}
update_ssh_port_iptables() { log_info '应用规则前已检测 SSH 端口；迁移请使用分阶段的 change-ssh-port 助手'; }
add_custom_ports() {
    local input port
    local -a ports=()
    # 仅在“交互模式且标准输入为终端”时才提示输入；非交互或管道输入一律不阻塞。
    if [[ "$INTERACTIVE_MODE" == true && -t 0 ]]; then
        printf '\n本次 inition 入站规则预览（IPv4 / IPv6）\n'
        printf '  TCP 放行：SSH %s\n' "${SSH_PORTS[*]}${NEW_SSH_PORT:+ $NEW_SSH_PORT}"
        printf '  TCP 放行：服务 %s，管理 %s，FTP %s（被动范围 %s）\n' \
            "${OPEN_TCP_PORTS[*]:-无}" "${MANAGEMENT_PORTS[*]:-无}" "${FTP_PORTS[*]:-无}" "${FTP_PASSIVE_RANGE/:/-}"
        printf '  TCP / UDP 均放行：%s-%s\n' "$HIGH_PORT_START" "$HIGH_PORT_END"
        printf '  已配置的额外放行：TCP %s，UDP %s\n' "${CUSTOM_TCP_PORTS[*]:-无}" "${CUSTOM_UDP_PORTS[*]:-无}"
        printf '  默认关闭：其余 TCP / UDP 端口的新入站连接。TCP / UDP 端口 0 会被丢弃。\n'
        printf '  实际可访问性还取决于服务是否监听、fail2ban 和其他防火墙规则。\n'
        read -r -p '额外 TCP 端口（空格分隔，回车不添加，同时应用到 IPv4 与 IPv6）：' input || return 1
        read -r -a ports <<< "$input"
        for port in "${ports[@]}"; do
            [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || { log_error "无效端口：$port"; return 1; }
            CUSTOM_TCP_PORTS+=("$((10#$port))")
        done
    fi
    ((${#CUSTOM_TCP_PORTS[@]})) && log_info "自定义 TCP 端口（IPv4/IPv6 一致）：${CUSTOM_TCP_PORTS[*]}"
    ((${#CUSTOM_UDP_PORTS[@]})) && log_info "自定义 UDP 端口（IPv4/IPv6 一致）：${CUSTOM_UDP_PORTS[*]}"
    return 0
}

setup_port0_log() {
    [[ "$DRY_RUN" != true ]] || { log_dry '写入限速的端口0日志配置'; return 0; }
    [[ -d /etc/rsyslog.d ]] || return 0
    cat > /etc/rsyslog.d/30-inition-port0.conf <<'CONF'
:msg, contains, "PORT0_DROP:" /var/log/port0_traffic.log
& stop
CONF
    cat > /etc/logrotate.d/inition-port0 <<'ROTATE'
/var/log/port0_traffic.log {
    daily
    maxsize 20M
    rotate 7
    compress
    missingok
    notifempty
    create 640 syslog adm
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate > /dev/null 2>&1 || true
    endscript
}
ROTATE
    rsyslogd -N1 >/dev/null 2>&1 || return 1
    systemctl restart rsyslog || return 1
}

install_fail2ban() {
    local -a packages=(fail2ban)
    if [[ "$F2B_BANACTION" == nftables* ]]; then
        if systemctl is-active --quiet nftables 2>/dev/null || systemctl is-enabled --quiet nftables 2>/dev/null; then
            log_error 'nftables.service 已启用，会 flush 整个 nft 规则集并与 Fail2ban 冲突；请先禁用后再运行'
            return 1
        fi
        packages+=(nftables)
    fi
    install_packages "${packages[@]}"
}

fail2ban_firewall_contains() {
    local ip="$1" family="$2" set_name command prefix nft_family
    case "$F2B_BANACTION" in
        nftables*)
            if [[ "$family" == 4 ]]; then
                set_name=addr-set-sshd
                nft_family=ip
            else
                set_name=addr6-set-sshd
                nft_family=ip6
            fi
            nft get element inet f2b-table "$set_name" "{ $ip }" >/dev/null 2>&1 &&
                nft list chain inet f2b-table f2b-chain 2>/dev/null |
                    grep -E "(^|[[:space:]])$nft_family saddr @$set_name[[:space:]].*(reject|drop)([[:space:]]|$)" >/dev/null
            ;;
        iptables*)
            if [[ "$family" == 4 ]]; then command=iptables; prefix=32; else command=ip6tables; prefix=128; fi
            "$command" -S f2b-sshd 2>/dev/null |
                awk -v addr="$ip/$prefix" '$1 == "-A" && $2 == "f2b-sshd" && $3 == "-s" && $4 == addr && $5 == "-j" && ($6 == "REJECT" || $6 == "DROP") {found=1} END {exit !found}'
            ;;
        *) return 1 ;;
    esac
}

# 仅探测文档保留地址，保留探测前已存在的封禁。
verify_fail2ban_dualstack() {
    [[ "$DRY_RUN" != true ]] || { log_dry '校验 fail2ban 双栈封禁（IPv4+IPv6）'; return 0; }
    systemctl is-active --quiet fail2ban || return 1
    local v4=203.0.113.211 v6=2001:db8::211 banned attempt ok4=0 ok6=0 added4=0 added6=0 cleanup=0
    banned=$(fail2ban-client get sshd banip) || return 1
    if ! tr ' ' '\n' <<< "$banned" | grep -Fx "$v4" >/dev/null; then
        fail2ban-client set sshd banip "$v4" >/dev/null && added4=1
    fi
    if ! tr ' ' '\n' <<< "$banned" | grep -Fx "$v6" >/dev/null; then
        fail2ban-client set sshd banip "$v6" >/dev/null && added6=1
    fi
    for attempt in 1 2 3 4 5; do
        fail2ban_firewall_contains "$v4" 4 && ok4=1
        fail2ban_firewall_contains "$v6" 6 && ok6=1
        ((ok4 && ok6)) && break
        sleep 1
    done
    (( ! added4 )) || fail2ban-client set sshd unbanip "$v4" >/dev/null || cleanup=1
    (( ! added6 )) || fail2ban-client set sshd unbanip "$v6" >/dev/null || cleanup=1
    (( ! cleanup )) || { log_error 'fail2ban 探测地址清理失败'; return 1; }
    ((ok4 && ok6)) || { log_error "fail2ban 双栈校验失败（$F2B_BANACTION）：IPv4=$ok4 IPv6=$ok6"; return 1; }
    log_info 'fail2ban 双栈封禁校验通过'
}

configure_fail2ban_after_external() {
    [[ "$DRY_RUN" != true ]] || { log_dry '校验/重载专用 jail.d/99-inition.local，不删除现有状态'; return 0; }
    if [[ "$F2B_BANACTION" == nftables* ]] && ! command -v nft >/dev/null 2>&1; then
        install_packages nftables || return 1
        command -v nft >/dev/null || { log_error '找不到 nft 命令，无法应用 Fail2ban nftables 动作'; return 1; }
    fi
    local f=/etc/fail2ban/jail.d/99-inition.local backup ports whitelist banned="" ip
    if systemctl is-active --quiet fail2ban; then
        banned=$(fail2ban-client get sshd banip 2>/dev/null) || return 1
    fi
    install -d -m 755 /etc/fail2ban/jail.d || return 1
    install -d -m 700 /var/backups/inition || return 1
    backup=$(mktemp /var/backups/inition/f2b-config.XXXXXX)
    if [[ -f "$f" ]]; then cp -a "$f" "$backup"; else echo absent > "$backup"; fi
    ports=$(IFS=,; echo "${SSH_PORTS[*]}")
    whitelist=$(get_fail2ban_whitelist) || return 1
    cat > "$f" <<EOF
# Managed by inition; other jails, filters, database and logs are preserved.
[sshd]
enabled = true
backend = systemd
port = $ports
banaction = $F2B_BANACTION
maxretry = $F2B_MAXRETRY
findtime = $F2B_FINDTIME
bantime = $F2B_BANTIME
ignoreip = $whitelist
EOF
    if ! fail2ban-client -t; then
        if grep -qx absent "$backup"; then rm -f "$f"; else cp -a "$backup" "$f"; fi
        log_error 'fail2ban 候选配置无效；已恢复原文件'; return 1
    fi
    systemctl enable fail2ban || return 1
    if systemctl is-active --quiet fail2ban; then
        fail2ban-client reload || { cp -a "$f" "$backup.failed"; if grep -qx absent "$backup"; then rm -f "$f"; else cp -a "$backup" "$f"; fi; fail2ban-client reload; return 1; }
        if [[ ${1:-} == refresh-ports ]] || ! fail2ban-client get sshd actions | grep -Fx "${F2B_BANACTION%%\[*}" >/dev/null; then
            log_info '重新加载 SSH jail 的端口及封禁方式，并保留封禁列表'
            fail2ban-client reload --restart sshd || return 1
            for ip in $banned; do fail2ban-client set sshd banip "$ip" || return 1; done
        fi
    else
        systemctl start fail2ban || return 1
    fi
    fail2ban-client get sshd actions | grep -Fx "${F2B_BANACTION%%\[*}" >/dev/null || return 1
    for ip in $banned; do fail2ban-client get sshd banip | tr ' ' '\n' | grep -Fxq "$ip" || return 1; done
    fail2ban-client status sshd || return 1
    verify_fail2ban_dualstack || return 1
}

valid_timezone() {
    [[ "$1" =~ ^[A-Za-z_+-]+(/[A-Za-z0-9_+-][A-Za-z0-9_+.-]*)*$ && -f "/usr/share/zoneinfo/$1" ]] &&
        [[ $(head -c 4 "/usr/share/zoneinfo/$1") == TZif ]]
}

detect_timezone_by_ip() {
    local fallback="${1:-$DEFAULT_TIMEZONE}"
    valid_timezone "$fallback" || fallback=$DEFAULT_TIMEZONE
    log_info "使用默认时区：$fallback" >&2
    printf '%s\n' "$fallback"
}
configure_timezone_ntp() {
    local tz="${TIMEZONE_OVERRIDE:-}" suggested current choice
    current=$(timedatectl show -p Timezone --value 2>/dev/null || true)
    if [[ "$INTERACTIVE_MODE" == true && -t 0 ]]; then
        suggested=$(detect_timezone_by_ip "$tz") || return 1
        printf '\n当前时区：%s\n请选择时区：\n' "${current:-未知}"
        cat <<MENU
  1) 新加坡        (Asia/Singapore)
  2) 中国          (Asia/Shanghai)
  3) 日本          (Asia/Tokyo)
  4) 美西时间      (America/Los_Angeles)
  5) 美东时间      (America/New_York)
  6) 英国时间      (Europe/London)
  7) 德国          (Europe/Berlin)
  8) 越南          (Asia/Ho_Chi_Minh)
  9) 印度          (Asia/Kolkata)
  10) 韩国         (Asia/Seoul)
  11) 使用推荐时区 ($suggested)
  12) 手动输入
  0) 保持当前时区不变
MENU
        while true; do
            read -r -p '请输入选项 [0-12，直接回车使用推荐]：' choice || return 1
            case "$choice" in
                0) tz=''; break ;;
                1) tz=Asia/Singapore ;; 2) tz=Asia/Shanghai ;; 3) tz=Asia/Tokyo ;;
                4) tz=America/Los_Angeles ;; 5) tz=America/New_York ;; 6) tz=Europe/London ;;
                7) tz=Europe/Berlin ;; 8) tz=Asia/Ho_Chi_Minh ;; 9) tz=Asia/Kolkata ;; 10) tz=Asia/Seoul ;;
                11|'') tz="$suggested" ;;
                12) read -r -p '请输入时区名称（如 Asia/Hong_Kong 或 UTC）：' tz || return 1 ;;
                *) log_warn '请输入 0 到 12 之间的选项'; continue ;;
            esac
            valid_timezone "$tz" && break
            log_warn "无效时区：${tz:-空值}，请重新选择"
        done
    else
        [[ -n "$tz" ]] || tz=$(detect_timezone_by_ip) || return 1
    fi
    if [[ -n "$tz" ]]; then
        valid_timezone "$tz" || { log_error "无效时区：$tz"; return 1; }
        execute timedatectl set-timezone "$tz" || return 1
        if [[ "$DRY_RUN" != true ]]; then
            [[ $(timedatectl show -p Timezone --value) == "$tz" ]] || return 1
            log_info "时区已验证：$tz"
        fi
    else
        log_info "保留当前时区：${current:-未知}"
    fi
    install_packages chrony || return 1
    execute systemctl enable --now chrony || return 1
}

configure_sysctl() {
    local ram pages low pressure high buffer conntrack target temp service running configured pid
    ram=$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    pages=$((ram * 1024 * 1024 / $(getconf PAGESIZE)))
    low=$((pages / 32)); pressure=$((pages / 16)); high=$((pages / 8))
    buffer=$((ram <= 2048 ? 4194304 : ram <= 8192 ? 8388608 : 16777216))
    conntrack=$((ram * 32)); ((conntrack < 65536)) && conntrack=65536
    ((conntrack > 1048576)) && conntrack=1048576
    target=$((ram * 128)); ((target < 262144)) && target=262144
    # 不继承现有 fs.file-max（可能是 9223372036854775807 之类的哨兵/极限值）；
    # 按内存推导一个合理值并设置上限，避免把异常巨大值写回配置。
    ((target > 2097152)) && target=2097152
    if [[ "$DRY_RUN" == true ]]; then
        log_dry "内存=${ram}MiB 档位=$SYSCTL_PROFILE tcp_mem=$low/$pressure/$high 缓冲=$buffer conntrack=$conntrack 转发=$IPV4_FORWARD/$IPV6_FORWARD 服务=${LIMIT_NOFILE_SERVICES[*]}"
        return 0
    fi
    install -d -m 700 /var/backups/inition
    sysctl -a 2>/dev/null > "/var/backups/inition/sysctl-$(date +%s%N).txt"
    temp=$(mktemp /etc/sysctl.d/.inition.XXXXXX) || return 1
    cat > "$temp" <<EOF
# inition v2.1 adaptive profile=$SYSCTL_PROFILE RAM=${ram}MiB
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_mem = $low $pressure $high
net.ipv4.tcp_rmem = 4096 131072 $buffer
net.ipv4.tcp_wmem = 4096 16384 $buffer
net.core.rmem_max = $buffer
net.core.wmem_max = $buffer
fs.file-max = $target
EOF
    if [[ "$SYSCTL_PROFILE" == proxy ]]; then
        cat >> "$temp" <<'EOF'
net.core.somaxconn = 16384
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.tcp_keepalive_time = 600
EOF
    fi
    if modprobe nf_conntrack; then echo "net.netfilter.nf_conntrack_max = $conntrack" >> "$temp"; else rm -f "$temp"; return 1; fi
    if [[ "$ENABLE_BBR" == true ]]; then
        modprobe tcp_bbr && modprobe sch_fq || { rm -f "$temp"; return 1; }
        printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' >> "$temp"
    fi
    [[ "$IPV4_FORWARD" == preserve ]] || echo "net.ipv4.ip_forward = $IPV4_FORWARD" >> "$temp"
    [[ "$IPV6_FORWARD" == preserve ]] || echo "net.ipv6.conf.all.forwarding = $IPV6_FORWARD" >> "$temp"
    # Explicit v6 forwarding requires an explicit RA policy, never silently alter accept_ra.
    if [[ "$IPV6_FORWARD" == 1 ]]; then log_warn '已显式启用 IPv6 转发；如需 RA 请确认静态路由或 accept_ra=2'; fi
    if ! sysctl -p "$temp"; then rm -f "$temp"; return 1; fi
    chmod 644 "$temp"; mv "$temp" /etc/sysctl.d/99-inition.conf || return 1
    for service in "${LIMIT_NOFILE_SERVICES[@]}"; do
        systemctl cat "$service" >/dev/null || return 1
        install -d -m 755 "/etc/systemd/system/$service.d" || return 1
        printf '[Service]\nLimitNOFILE=%s\n' "$LIMIT_NOFILE" > "/etc/systemd/system/$service.d/90-inition-limits.conf"
    done
    systemctl daemon-reload || return 1
    log_info "自适应 sysctl 已应用（fs.file-max=${target}）"
    # 仅写入配置并 daemon-reload；绝不重启 docker 等运行中的服务。
    # 明确区分“配置值”与“运行中进程实际限制”，提示需在维护窗口重启后生效。
    for service in "${LIMIT_NOFILE_SERVICES[@]}"; do
        configured=$(systemctl show -p LimitNOFILE --value "$service" 2>/dev/null)
        pid=$(systemctl show -p MainPID --value "$service" 2>/dev/null)
        running=""
        if [[ "$pid" =~ ^[0-9]+$ ]] && ((pid > 0)) && [[ -r "/proc/$pid/limits" ]]; then
            running=$(awk '/Max open files/ {print $4}' "/proc/$pid/limits")
        fi
        if [[ -n "$running" && "$running" != "unlimited" && -n "$configured" && "$running" != "$configured" ]]; then
            log_warn "$service：运行中进程 LimitNOFILE=$running，配置值=$configured；需在维护窗口重启该服务后才会生效（本次未重启）"
        else
            log_info "$service：已写入 LimitNOFILE=$configured（配置级）；如与运行值不同需重启后生效"
        fi
    done
}

configure_swap() {
    local ram target current
    ram=$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    [[ -z "$ZRAM_TEST_RAM_MB" ]] || ram=$ZRAM_TEST_RAM_MB
    if [[ "$ENABLE_ZRAM" == true ]] && ((ram <= 2048)); then
        target=$((ram / 2))
        if [[ "$DRY_RUN" == true ]]; then log_dry "持久化 zram 目标=${target}MiB（内存/2；按同一目标校验）"; return 0; fi
        if systemctl is-active --quiet inition-zram; then log_info '受管的持久化 zram 已在运行'; return 0; fi
        # Do not reformat pre-existing third-party zram devices.
        if zramctl --noheadings --output NAME | grep -q .; then log_error '存在未受管的 zram：拒绝重新配置'; return 1; fi
        install -d -m 755 /usr/local/libexec
        printf 'SIZE_MB=%s\n' "$target" > /etc/inition-zram.conf
        cat > /usr/local/libexec/inition-zram <<'ZRAM'
#!/bin/bash
set -euo pipefail
source /etc/inition-zram.conf
case "$1" in
start)
    modprobe zram
    dev=$(zramctl --find --size "${SIZE_MB}M" --algorithm lz4)
    if ! mkswap "$dev" || ! swapon -p 100 "$dev"; then zramctl --reset "$dev"; exit 1; fi
    printf '%s\n' "$dev" > /run/inition-zram.device
    ;;
stop)
    [[ -f /run/inition-zram.device ]] || exit 0
    dev=$(cat /run/inition-zram.device)
    swapoff "$dev"
    zramctl --reset "$dev"
    rm -f /run/inition-zram.device
    ;;
*) exit 2 ;;
esac
ZRAM
        chmod 700 /usr/local/libexec/inition-zram
        cat > /etc/systemd/system/inition-zram.service <<'UNIT'
[Unit]
Description=inition persistent zram swap (owned device only)
After=systemd-modules-load.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/libexec/inition-zram start
ExecStop=/usr/local/libexec/inition-zram stop
[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload && systemctl enable --now inition-zram || return 1
        log_info "持久化 zram ${target}MiB；未做全局 swappiness 覆盖"
        return 0
    fi
    current=$(awk '/SwapTotal:/ {print int($2/1024)}' /proc/meminfo)
    if ((ram <= 1024)); then target=$((ram*2)); elif ((ram <= 4096)); then target=$ram; elif ((ram <= 16384)); then target=4096; else target=8192; fi
    ((current >= target * 8 / 10)) && { log_info '现有 swap 已足够'; return 0; }
    [[ "$DRY_RUN" != true ]] || { log_dry "如不存在则创建 ${target}MiB 的 ext4/xfs swapfile"; return 0; }
    [[ ! -e /swapfile && ! -L /swapfile ]] || { log_warn '保留现有 swapfile；不调整大小'; return 0; }
    local fs avail
    fs=$(findmnt -no FSTYPE /)
    [[ "$fs" == ext4 || "$fs" == xfs ]] || { log_error "$fs 上的 swapfile 需要针对文件系统的专门处理"; return 1; }
    avail=$(df -Pm / | awk 'NR==2 {print $4}')
    ((avail > target + 1024)) || return 1
    (umask 077; set -o noclobber; : > /swapfile) || return 1
    if ! fallocate -l "${target}M" /swapfile || ! mkswap /swapfile || ! swapon /swapfile; then rm -f /swapfile; return 1; fi
    grep -qE '^/swapfile[[:space:]]' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    install -d -m 700 "$STATE_DIR"; touch "$STATE_DIR/owns-swapfile"
    printf 'vm.swappiness = 10\n' > /etc/sysctl.d/99-inition-swap.conf
    sysctl -p /etc/sysctl.d/99-inition-swap.conf || return 1
}

run_external_script() {
    log_error '外部脚本模块已移除；项目脚本均随项目发布'
    return 2
}

prompt_ssh_port() {
    [[ "$INTERACTIVE_MODE" == true && -t 0 ]] || { log_error 'SSH 端口迁移仅允许在交互终端中执行'; return 1; }
    local port listeners
    printf '当前 SSH 监听端口：%s\n' "${SSH_PORTS[*]}"
    read -r -p '请输入新的 SSH 端口（直接回车保留原端口）：' port || return 1
    [[ -n "$port" ]] || { log_info '已取消 SSH 端口迁移'; return 0; }
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || { log_error '端口必须是 1 到 65535 的数字'; return 1; }
    port=$((10#$port))
    listeners=$(ss -H -lnt "sport = :$port") || return 1
    if [[ -n "$listeners" ]]; then
        if ! ss -H -lntp "sport = :$port" | grep -E '"sshd"' >/dev/null &&
           ! { systemctl is-active --quiet ssh.socket && systemctl show ssh.socket -p Listen --value | awk -v port="$port" '$2=="(Stream)" && $1 ~ (":" port "$") {found=1} END {exit !found}'; }; then
            log_error "端口 $port 已被其他服务占用"; return 1
        fi
        ADOPT_SSH_PORT=true
    fi
    [[ -f "$SSH_HELPER" ]] || { log_error "未找到 SSH 端口助手：$SSH_HELPER"; return 1; }
    NEW_SSH_PORT=$port
}

finish_ssh_migration() (
    local txn
    txn=$(cat "$STATE_DIR/pending") || return 1
    exec 8> "$STATE_DIR/firewall.lock"
    flock -x 8 || return 1
    [[ $(cat "$STATE_DIR/pending") == "$txn" ]] || return 1
    bash "$SSH_HELPER" --apply-ssh-listener "$NEW_SSH_PORT" "$txn" 9>&- || return 1
    detect_ssh_port || return 1
    if [[ "$MOD_FAIL2BAN" == true ]] || systemctl is-active --quiet fail2ban; then
        touch "$txn/sshd-jail.changed" || return 1
        configure_fail2ban_after_external refresh-ports || return 1
        log_info "fail2ban 已重新读取 SSH 端口：${SSH_PORTS[*]}"
    else
        log_warn 'fail2ban 当前未运行，未执行重载'
    fi
    touch "$txn/ssh-ready" || return 1
    log_warn "请在回滚计时结束前从 SSH 端口 $NEW_SSH_PORT 登录，再运行：bash $INITION_SCRIPT --confirm-firewall"
)

show_status() {
    printf '\n=== inition v2.1 实际状态 ===\n'
    ss -lntp | grep -E 'sshd|State' || true
    iptables --version
    for family in iptables ip6tables; do "$family" -S INPUT; "$family" -S INITION_INPUT 2>/dev/null || true; done
    systemctl is-active fail2ban chrony inition-firewall inition-zram || true
    sysctl net.ipv4.tcp_congestion_control net.ipv4.ip_forward net.ipv6.conf.all.forwarding
    swapon --show
    timedatectl show -p Timezone -p NTPSynchronized
    [[ ! -f "$STATE_DIR/pending" ]] || printf '警告：存在待确认的防火墙事务：%s\n' "$(cat "$STATE_DIR/pending")"
    return 0
}

do_uninstall() {
    log_error '已禁用自动卸载：待处理变更请使用 --rollback-firewall；请显式恢复保留的备份。不会执行任何全局规则/配置删除。'
    return 2
}

run_step() {
    local label="$1"; shift
    log_step "$label"
    if "$@"; then log_info "通过：$label"; else log_error "失败：$label；已停止（防火墙回滚计时仍生效）"; return 1; fi
}

# [缺陷5] 中文完成摘要：汇总关键结果与需要人工跟进的项。
print_completion_summary() {
    local pending_msg f2b_state tz fdmax svc_msg
    if [[ -f "$STATE_DIR/pending" ]]; then
        pending_msg=$(cat "$STATE_DIR/pending")
        if [[ -f "$pending_msg/ssh-port" ]]; then
            pending_msg+="（请从端口 $(cat "$pending_msg/ssh-port") 登录后执行 --confirm-firewall，超时自动回滚）"
        else
            pending_msg+="（验证新 SSH 连接后执行 --confirm-firewall，超时自动回滚）"
        fi
    else
        pending_msg="无待确认事务"
    fi
    if [[ "${MOD_FAIL2BAN:-false}" == true ]]; then
        f2b_state="运行中（nftables 双栈封禁 IPv4+IPv6，已校验）"
    elif systemctl is-active --quiet fail2ban; then
        f2b_state="运行中（本次未处理）"
    else
        f2b_state="未运行"
    fi
    tz=$(timedatectl show -p Timezone --value 2>/dev/null || echo 未知)
    if [[ "${MOD_SYSCTL:-false}" == true ]]; then
        fdmax="$(sysctl -n fs.file-max 2>/dev/null || echo 未知)（按内存推导并设上限，不再继承哨兵值）"
        if ((${#LIMIT_NOFILE_SERVICES[@]})); then
            svc_msg="已写入 ${LIMIT_NOFILE_SERVICES[*]} 的 LimitNOFILE=${LIMIT_NOFILE}（配置级，需维护窗口重启对应服务后生效，本次未重启）"
        else
            svc_msg="未涉及"
        fi
    else
        fdmax="$(sysctl -n fs.file-max 2>/dev/null || echo 未知)（本次未调整）"
        svc_msg="本次未处理"
    fi
    printf '\n════════════════════════════════════════════\n'
    printf '  inition 执行完成摘要\n'
    printf '════════════════════════════════════════════\n'
    printf '  SSH 端口：        %s（已保留原有端口）\n' "${SSH_PORTS[*]:-未检测}"
    printf '  防火墙事务：      %s\n' "$pending_msg"
    printf '  fail2ban：        %s\n' "$f2b_state"
    printf '  fs.file-max：     %s\n' "$fdmax"
    printf '  服务 NOFILE：     %s\n' "$svc_msg"
    printf '  时区：            %s\n' "$tz"
    printf '  脚本执行结束。\n'
    printf '════════════════════════════════════════════\n'
}

main() {
    [[ "$ACTION" != help ]] || return 0
    local NEW_SSH_PORT='' ADOPT_SSH_PORT=false
    check_root
    load_config || return 1
    local SSH_HELPER="${SSH_PORT_HELPER:-$DEFAULT_SSH_HELPER}"
    if [[ "$ACTION" == apply && -f /etc/inition/firewall.conf ]]; then
        local saved_retired
        saved_retired=$( (source /etc/inition/firewall.conf && printf '%s\n' "${RETIRED_SSH_PORTS[@]}") ) || return 1
        if [[ -n "$saved_retired" ]]; then mapfile -t RETIRED_SSH_PORTS <<< "$saved_retired"; fi
    fi
    case "$ACTION" in
        confirm) detect_ssh_port && confirm_firewall; return ;;
        restore-owned) restore_owned "$RESTORE_FAMILY" "$RESTORE_FILE"; return ;;
        rollback) rollback_iptables; return ;;
        status) show_status; return ;;
        uninstall) do_uninstall; return ;;
        boot) boot_firewall; return ;;
    esac
    detect_os
    export DEBIAN_FRONTEND=noninteractive
    if [[ "$DRY_RUN" == true ]]; then LOG_FILE=/dev/null; else
        install -d -m 700 "$STATE_DIR" /var/backups/inition || return 1
        exec 9> "$STATE_DIR/apply.lock"; flock -n 9 || { log_error '已有另一个 apply 正在运行'; return 1; }
    fi
    if [[ -n "$MODULES_OVERRIDE" ]]; then
        MOD_UPDATE=false MOD_BASIC_TOOLS=false MOD_CUSTOM_TOOLS=false MOD_RSYSLOG=false MOD_FIREWALL=false MOD_IPV6_FIREWALL=false MOD_FAIL2BAN=false MOD_EXTERNAL_SCRIPT=false MOD_SSH_PORT=false MOD_SYSCTL=false MOD_SWAP=false MOD_TIMEZONE=false MOD_BLOCK_SUBNETS=false
        local module
        for module in ${MODULES_OVERRIDE//,/ }; do
            case "$module" in
                update) MOD_UPDATE=true ;; tools) MOD_BASIC_TOOLS=true ;; custom-tools) MOD_CUSTOM_TOOLS=true ;;
                logging) MOD_RSYSLOG=true ;; firewall) MOD_FIREWALL=true; MOD_IPV6_FIREWALL=true ;;
                fail2ban) MOD_FAIL2BAN=true ;; sysctl) MOD_SYSCTL=true ;; swap) MOD_SWAP=true ;;
                timezone) MOD_TIMEZONE=true ;; external) log_warn '外部脚本模块已移除，忽略 external' ;; ssh-port) MOD_SSH_PORT=true ;; subnets) MOD_BLOCK_SUBNETS=true ;;
                *) log_error "未知模块：$module"; return 2 ;;
            esac
        done
    elif [[ "$INTERACTIVE_MODE" == true && -t 0 ]]; then show_main_menu; fi
    detect_ssh_port || return 1
    if [[ "${MOD_SSH_PORT:-false}" == true ]]; then
        if [[ "$DRY_RUN" == true ]]; then
            log_dry '交互执行时询问新 SSH 端口，先放行双栈防火墙再更新监听'
        else
            prompt_ssh_port || return 1
            if [[ -n "$NEW_SSH_PORT" && ( -e "$STATE_DIR/pending" || -e "$STATE_DIR/ssh-pending" ) ]]; then
                log_error '已有待确认的防火墙或 SSH 事务，请先处理或等待回滚'
                return 1
            fi
        fi
    fi
    [[ "$MOD_UPDATE" != true ]] || run_step update update_system || return 1
    [[ "$MOD_BASIC_TOOLS" != true ]] || run_step tools install_basic_tools || return 1
    [[ "$MOD_CUSTOM_TOOLS" != true ]] || run_step custom-tools install_custom_tools || return 1
    [[ "$MOD_RSYSLOG" != true ]] || run_step logging install_and_configure_rsyslog || return 1
    if [[ "$MOD_FAIL2BAN" == true ]]; then
        run_step fail2ban-install install_fail2ban || return 1
    fi
    [[ "$MOD_EXTERNAL_SCRIPT" != true ]] || { log_warn '外部脚本模块已移除，跳过'; MOD_EXTERNAL_SCRIPT=false; }
    [[ "$MOD_SYSCTL" != true ]] || run_step sysctl configure_sysctl || return 1
    [[ "$MOD_SWAP" != true ]] || run_step swap configure_swap || return 1
    [[ "$MOD_TIMEZONE" != true ]] || run_step timezone configure_timezone_ntp || return 1
    if [[ "$MOD_FIREWALL" == true || "$MOD_IPV6_FIREWALL" == true ]]; then
        add_custom_ports || return 1
        run_step port0-logging setup_port0_log || return 1
    fi
    if [[ -n "$NEW_SSH_PORT" ]]; then
        SSH_PORTS+=("$NEW_SSH_PORT")
    fi
    if [[ "$MOD_FIREWALL" == true || "$MOD_IPV6_FIREWALL" == true || -n "$NEW_SSH_PORT" ]]; then
        run_step firewall firewall_transaction || return 1
    fi
    if [[ -n "$NEW_SSH_PORT" ]]; then
        run_step ssh-port finish_ssh_migration || { rollback_iptables; return 1; }
    elif [[ "$MOD_FAIL2BAN" == true ]]; then
        run_step fail2ban-config configure_fail2ban_after_external || return 1
    fi
    [[ "$MOD_BLOCK_SUBNETS" != true ]] || run_step subnets block_bad_subnets || return 1
    print_completion_summary
    show_status
    return 0
}
