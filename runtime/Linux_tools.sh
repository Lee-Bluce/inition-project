#!/bin/bash
# Safe network/SSH tools for systemd + netplan (including Ubuntu 26.04).
set -euo pipefail
case "${1:---help}" in
    --help|-h)
        echo '用法：sudo ./inition network --ssh-port PORT | --add-ip NIC IP/CIDR | --del-ip NIC IP/CIDR | --gateway NIC IPv4 | --hostname NAME'
        exit 0
        ;;
esac

SCRIPT=$(readlink -f "$0")
INITION_SCRIPT="${SCRIPT%/*}/inition.sh"
require_root() { [[ $EUID == 0 ]] || { echo 'root required' >&2; exit 1; }; }
require_root

# Called by inition while it holds the firewall transaction lock.
apply_ssh_listener() {
    local port=$1 txn=$2 socket=false service=ssh.service active=false path listeners family socket_listen previous
    local ssh_config=/etc/ssh/sshd_config.d/00-inition-ports.conf
    local socket_config=/etc/systemd/system/ssh.socket.d/90-inition-ports.conf
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535)) || return 1
    [[ -d "$txn" && $(cat "$txn/ssh-port") == "$port" ]] || return 1
    grep -Fxq "$port" "$txn/ssh-ports" || return 1
    /usr/sbin/sshd -t
    listeners=$(ss -H -lnt "sport = :$port")
    if [[ ! -f "$txn/ssh-adopt" && -n "$listeners" ]]; then
        echo "端口 $port 已有监听" >&2
        return 1
    fi
    for family in 4 6; do
        grep -Fxq -- "-A INITION_INPUT -p tcp --dport $port -j ACCEPT" "$txn/candidate.v$family.owned"
    done
    if systemctl is-active --quiet ssh.socket; then
        socket=true
        [[ $(systemctl show -p Accept --value ssh.socket) == no ]] || return 1
        path=$socket_config
    else
        systemctl is-active --quiet "$service" || service=sshd.service
        systemctl is-active --quiet "$service" || return 1
        path=$ssh_config
    fi
    if systemctl is-active --quiet "$service"; then
        active=true
        if [[ "$socket" == true && $(systemctl show -p KillMode --value "$service") != process ]]; then
            echo 'SSH 服务停止时可能关闭现有会话，已中止迁移' >&2
            return 1
        fi
    fi
    install -d -m 755 "$(dirname "$path")"
    previous="$txn/ssh-config.before"
    if [[ -e "$path" ]]; then cp -a "$path" "$previous"; fi
    if [[ "$socket" == true ]]; then
        socket_listen=$(systemctl show -p Listen --value ssh.socket)
        printf '[Socket]\nListenStream=\n' > "$path"
        if [[ "$socket_listen" == *'0.0.0.0:'* && "$socket_listen" == *'[::]:'* ]]; then
            # Preserve the existing split IPv4/IPv6 layout on this socket.
            printf '\n[Socket]\nBindIPv6Only=ipv6-only\nListenStream=0.0.0.0:%s\nListenStream=[::]:%s\n' "$port" "$port" >> "$path"
        else
            printf '\n[Socket]\nListenStream=%s\n' "$port" >> "$path"
        fi
        systemctl daemon-reload
        if [[ $(systemctl show -p Listen --value ssh.socket | awk '$2=="(Stream)" {n=split($1,a,":"); print a[n]}' | sort -u) != "$port" ]]; then
            if [[ -e "$previous" ]]; then cp -a "$previous" "$path"; else rm -f "$path"; fi
            systemctl daemon-reload
            echo '其他 SSH socket 配置仍声明旧监听端口' >&2
            return 1
        fi
        systemctl stop "$service"
        systemctl restart ssh.socket
        if [[ "$active" == true ]]; then systemctl start "$service"; fi
    else
        # With no explicit Port, adding one suppresses sshd's default 22.
        printf 'Port %s\n' "$port" > "$txn/sshd-ports.conf"
        install -m 644 "$txn/sshd-ports.conf" "$path"
        if ! /usr/sbin/sshd -t || [[ $(/usr/sbin/sshd -T | awk '$1=="listenaddress" {n=split($2,a,":"); print a[n]}' | sort -u) != "$port" ]]; then
            if [[ -e "$previous" ]]; then cp -a "$previous" "$path"; else rm -f "$path"; fi
            echo 'SSH 候选配置未通过校验，或其他配置仍声明旧监听端口' >&2
            return 1
        fi
        systemctl reload "$service"
    fi
    # A service reload can return before sshd binds its new sockets.
    if ! timeout 8 bash -c '
        while :; do
            old_listening=false
            while read -r old; do
                [[ $old == "$1" ]] && continue
                listeners=$(ss -H -lntp "sport = :$old") || exit 1
                if [[ $listeners == *\"sshd\"* || $listeners == *\"sshd-session\"* ]]; then
                    old_listening=true
                    break
                fi
            done < "$2"
            if [[ $old_listening == true ]]; then sleep 0.2; continue; fi
            for host in 127.0.0.1 ::1; do
                if { exec 3<>"/dev/tcp/$host/$1"; } 2>/dev/null; then
                    read -t 1 -r banner <&3 && [[ $banner == SSH-* ]] && exit 0
                    exec 3>&-
                fi
            done
            sleep 0.2
        done' bash "$port" "$txn/ssh-ports"; then
        echo "SSH 端口 $port 未在 8 秒内通过监听验证" >&2
        return 1
    fi
}

netplan_edit() {
    local operation=$1 nic=$2 value=$3
    command -v netplan >/dev/null || { echo 'Only netplan networks supported; do not rewrite another network manager' >&2; return 1; }
    [[ "$nic" =~ ^[a-zA-Z0-9_.:-]+$ ]] || return 1
    ip link show dev "$nic" >/dev/null
    python3 - "$operation" "$value" <<'PY'
import ipaddress,sys
if sys.argv[1] in ('add-ip','del-ip'): ipaddress.ip_interface(sys.argv[2])
else: ipaddress.IPv4Address(sys.argv[2])
PY
    local dir
    dir="/var/backups/inition/netplan-$(date +%Y%m%dT%H%M%S)-$$"
    install -d -m 700 "$dir"
    cp -a /etc/netplan "$dir/"
    # Merged netplan config handles multiple YAML files without assuming one filename.
    netplan get > "$dir/merged.yaml"
    python3 - "$dir/merged.yaml" "$dir/new.yaml" "$operation" "$nic" "$value" <<'PY'
import sys,yaml
src,dest,op,nic,value=sys.argv[1:]
data=yaml.safe_load(open(src))
node=data['network']['ethernets'][nic]
addresses=node.setdefault('addresses',[])
if op=='add-ip':
    if value not in addresses: addresses.append(value)
elif op=='del-ip':
    if value not in addresses: raise SystemExit('Address not configured')
    if len(addresses)<=1: raise SystemExit('Refusing removal of last address')
    addresses.remove(value)
elif op=='gateway':
    routes=[r for r in node.get('routes',[]) if str(r.get('to')) not in ('default','0.0.0.0/0')]
    routes.append({'to':'default','via':value}); node['routes']=routes
    node.pop('gateway4',None)
else: raise SystemExit('Unknown operation')
with open(dest,'w') as f: yaml.safe_dump(data,f,sort_keys=False)
PY
    echo 'Network edits require interactive netplan try confirmation; access via provider console is recommended.'
    read -r -p 'Type APPLY to stage this network change: ' confirm
    [[ "$confirm" == APPLY ]] || return 1
    # No source YAML is destroyed; move into the retained backup for a deterministic merge.
    install -d -m 700 "$dir/original-files"
    find /etc/netplan -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) -exec mv -t "$dir/original-files" -- {} +
    install -m 600 "$dir/new.yaml" /etc/netplan/90-inition.yaml
    if ! netplan generate || ! netplan try --timeout 120; then
        rm -f /etc/netplan/90-inition.yaml
        find "$dir/original-files" -maxdepth 1 -type f -exec cp -a -t /etc/netplan -- {} +
        netplan generate && netplan apply
        return 1
    fi
    echo "Network confirmed. Original YAML retained: $dir"
}

case "${1:---help}" in
    --apply-ssh-listener) apply_ssh_listener "${2:?port required}" "${3:?transaction required}" ;;
    --ssh-port|--stage-ssh-port) exec bash "$INITION_SCRIPT" --non-interactive --modules ssh-port --ssh-port "${2:?port required}" ;;
    --add-ip) netplan_edit add-ip "${2:?interface}" "${3:?IP/CIDR}" ;;
    --del-ip) netplan_edit del-ip "${2:?interface}" "${3:?IP/CIDR}" ;;
    --gateway) netplan_edit gateway "${2:?interface}" "${3:?IPv4 gateway}" ;;
    --hostname) hostnamectl set-hostname "${2:?hostname}" ;;
    *) echo 'Unknown operation' >&2; exit 2 ;;
esac
