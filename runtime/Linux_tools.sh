#!/bin/bash
# Safe network/SSH tools for systemd + netplan (including Ubuntu 26.04).
set -euo pipefail
case "${1:---help}" in
    --help|-h)
        echo '用法：sudo ./inition network --stage-ssh-port PORT | --confirm-ssh | --rollback-ssh | --add-ip NIC IP/CIDR | --del-ip NIC IP/CIDR | --gateway NIC IPv4 | --hostname NAME'
        exit 0
        ;;
esac

SCRIPT=$(readlink -f "$0")
INITION_SCRIPT="${SCRIPT%/*}/inition.sh"
SSH_STATE=/var/lib/inition/ssh-pending
require_root() { [[ $EUID == 0 ]] || { echo 'root required' >&2; exit 1; }; }
require_root

# Called by inition while it holds the firewall transaction lock.
apply_ssh_listener() {
    local port=$1 txn=$2 phase=${3:-stage} socket=false service=ssh.service active=false path listeners address family socket_listen
    local ssh_config=/etc/ssh/sshd_config.d/00-inition-ports.conf
    local socket_config=/etc/systemd/system/ssh.socket.d/90-inition-ports.conf
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535)) || return 1
    [[ -d "$txn" && $(cat "$txn/ssh-port") == "$port" ]] || return 1
    grep -Fxq "$port" "$txn/ssh-ports" || return 1
    /usr/sbin/sshd -t
    listeners=$(ss -H -lnt "sport = :$port")
    if [[ "$phase" == stage && ! -f "$txn/ssh-adopt" && -n "$listeners" ]]; then
        echo "端口 $port 已有监听" >&2
        return 1
    fi
    for family in iptables ip6tables; do
        "$family" -C INPUT -j INITION_INPUT
        while read -r address; do
            "$family" -C INITION_INPUT -p tcp --dport "$address" -j ACCEPT
        done < "$txn/ssh-ports"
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
    if [[ "$phase" == stage ]]; then
    if [[ -e "$path" ]]; then cp -a "$path" "$txn/ssh-config.before"; fi
    if [[ -e /etc/fail2ban/jail.d/99-inition.local ]]; then
        cp -a /etc/fail2ban/jail.d/99-inition.local "$txn/sshd-jail.before"
    fi
    if systemctl is-active --quiet fail2ban; then
        fail2ban-client get sshd banip > "$txn/sshd-bans.before"
    fi
    cat > "$txn/restore-ssh.sh" <<EOF
#!/bin/bash
set -eu
if [[ -e '$txn/ssh-config.before' ]]; then
    cp -a '$txn/ssh-config.before' '$path'
else
    rm -f '$path'
fi
/usr/sbin/sshd -t
if [[ '$socket' == true ]]; then
    systemctl daemon-reload
    systemctl stop '$service'
    systemctl restart ssh.socket
    if [[ '$active' == true ]]; then systemctl start '$service'; fi
else
    systemctl reload '$service'
fi
if [[ -f '$txn/sshd-jail.changed' ]]; then
    live_bans=''
    if systemctl is-active --quiet fail2ban; then
        live_bans=\$(fail2ban-client get sshd banip) || true
    fi
    if [[ -e '$txn/sshd-jail.before' ]]; then
        cp -a '$txn/sshd-jail.before' /etc/fail2ban/jail.d/99-inition.local
    else
        rm -f /etc/fail2ban/jail.d/99-inition.local
    fi
    if systemctl is-active --quiet fail2ban; then
        fail2ban-client reload --restart sshd || fail2ban-client reload
        # Keep bans from before migration and bans added while it was pending.
        if [[ -s '$txn/sshd-bans.before' || -n "\$live_bans" ]]; then
            saved_bans=''
            if [[ -f '$txn/sshd-bans.before' ]]; then saved_bans=\$(cat '$txn/sshd-bans.before'); fi
            for banned_ip in \$saved_bans \$live_bans; do
                fail2ban-client set sshd banip "\$banned_ip" >/dev/null
            done
        fi
    fi
fi
EOF
    chmod 700 "$txn/restore-ssh.sh"
    fi
    if [[ "$phase" == stage && -f "$txn/ssh-adopt" ]]; then return 0; fi
    install -d -m 755 "$(dirname "$path")"
    if [[ "$socket" == true ]]; then
        socket_listen=$(systemctl show -p Listen --value ssh.socket)
        if [[ "$phase" == final ]]; then
            printf '[Socket]\nListenStream=\n' > "$path"
        fi
        if [[ "$socket_listen" == *'0.0.0.0:'* && "$socket_listen" == *'[::]:'* ]]; then
            # Preserve the existing split IPv4/IPv6 layout on this socket.
            printf '\n[Socket]\nBindIPv6Only=ipv6-only\nListenStream=0.0.0.0:%s\nListenStream=[::]:%s\n' "$port" "$port" >> "$path"
        else
            printf '\n[Socket]\nListenStream=%s\n' "$port" >> "$path"
        fi
        systemctl daemon-reload
        if [[ "$phase" == final ]]; then
            [[ $(systemctl show -p Listen --value ssh.socket | awk '$2=="(Stream)" {n=split($1,a,":"); print a[n]}' | sort -u) == "$port" ]] || return 1
        fi
        systemctl stop "$service"
        systemctl restart ssh.socket
        if [[ "$active" == true ]]; then systemctl start "$service"; fi
    else
        # With no explicit Port, adding one suppresses sshd's default 22.
        : > "$txn/sshd-ports.conf"
        if [[ "$phase" == stage ]]; then
            /usr/sbin/sshd -T | awk '$1=="port" {print "Port " $2}' > "$txn/sshd-ports.conf"
        fi
        printf 'Port %s\n' "$port" >> "$txn/sshd-ports.conf"
        install -m 644 "$txn/sshd-ports.conf" "$path"
        /usr/sbin/sshd -t
        if [[ "$phase" == final ]]; then
            [[ $(/usr/sbin/sshd -T | awk '$1=="listenaddress" {n=split($2,a,":"); print a[n]}' | sort -u) == "$port" ]] || {
                echo '其他 SSH 配置仍声明旧监听端口，无法安全提交' >&2
                return 1
            }
        fi
        systemctl reload "$service"
    fi
    # A local SSH identification string verifies the listener is actually SSH.
    timeout 8 bash -c 'for host in 127.0.0.1 ::1; do
        if { exec 3<>"/dev/tcp/$host/$1"; } 2>/dev/null; then
            read -t 3 -r banner <&3 && [[ $banner == SSH-* ]] && exit 0
            exec 3>&-
        fi
    done; exit 1' bash "$port"
    if [[ "$phase" == final ]]; then
        while read -r address; do
            [[ "$address" == "$port" ]] && continue
            listeners=$(ss -H -lntp "sport = :$address")
            if grep -qE '"sshd"|"sshd-session"' <<< "$listeners"; then return 1; fi
        done < "$txn/ssh-ports"
    fi
}

stage_ssh_port() {
    local port=${1:?port required} dir socket=false p ports socket_ports listener_ports
    [[ "$port" =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535)) || return 1
    [[ ! -f "$SSH_STATE" ]] || { echo 'SSH migration already pending' >&2; return 1; }
    if ss -H -lnt "sport = :$port" | grep -q .; then echo "Port $port already occupied" >&2; return 1; fi
    /usr/sbin/sshd -t
    dir="/var/backups/inition/ssh-$(date +%Y%m%dT%H%M%S)-$$"
    install -d -m 700 "$dir" /var/lib/inition
    install -d -m 755 /etc/ssh/sshd_config.d /etc/systemd/system/ssh.socket.d
    for p in /etc/ssh/sshd_config.d/00-inition-ports.conf /etc/systemd/system/ssh.socket.d/90-inition-ports.conf; do
        if [[ -e "$p" ]]; then cp -a "$p" "$dir/$(basename "$p")"; else touch "$dir/$(basename "$p").absent"; fi
    done
    systemctl is-active --quiet ssh.socket && socket=true
    printf '%s\n' "$socket" > "$dir/socket-active"
    socket_ports=""
    if [[ "$socket" == true ]]; then
        socket_ports=$(systemctl show ssh.socket -p Listen --value 2>/dev/null | sed -nE 's/.*:([0-9]+)( \(Stream\))?$/\1/p')
    fi
    listener_ports=$(ss -H -lntp 2>/dev/null | sed -nE '/users:\(\("(sshd|systemd)"/s/.*:([0-9]+)[[:space:]].*/\1/p' || true)
    ports=$( { /usr/sbin/sshd -T | awk '$1=="port"{print $2}'; printf '%s\n' "$socket_ports" "$listener_ports" "$port"; } | grep -E '^[0-9]+$' | sort -nu)
    [[ -n "$ports" ]] || { echo 'Unable to determine existing SSH ports' >&2; return 1; }
    echo "$ports" > "$dir/ports"
    # Roll back SSH files/listeners even if parent session dies.
    cat > "$dir/rollback.sh" <<EOF
#!/bin/bash
set -euo pipefail
[[ -f '$SSH_STATE' && \$(cat '$SSH_STATE') == '$dir' ]] || exit 0
for path in /etc/ssh/sshd_config.d/00-inition-ports.conf /etc/systemd/system/ssh.socket.d/90-inition-ports.conf; do
    name=\$(basename "\$path")
    if [[ -f '$dir/'"\$name.absent" ]]; then rm -f "\$path"; else cp -a '$dir/'"\$name" "\$path"; fi
done
/usr/sbin/sshd -t
systemctl daemon-reload
if [[ '$socket' == true ]]; then systemctl restart ssh.socket; fi
systemctl restart ssh.service
if [[ -f /var/lib/inition/pending ]]; then bash $(printf '%q' "$INITION_SCRIPT") --rollback-firewall; fi
rm -f '$SSH_STATE'
EOF
    chmod 700 "$dir/rollback.sh"
    echo "$dir" > "$SSH_STATE"
    echo "inition-ssh-rollback-$(date +%s)-$$" > "$dir/unit"
    systemd-run --quiet --unit="$(cat "$dir/unit")" --on-active=180s /bin/bash "$dir/rollback.sh"
    # Firewall accepts old AND new ports before changing the listener.
    printf 'SSH_PORTS=(' > "$dir/firewall.conf"
    tr '\n' ' ' < "$dir/ports" >> "$dir/firewall.conf"
    printf ')\n' >> "$dir/firewall.conf"
    if ! bash "$INITION_SCRIPT" --non-interactive --config "$dir/firewall.conf" --modules firewall; then
        bash "$dir/rollback.sh"; return 1
    fi
    while read -r p; do
        iptables -C INITION_INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || { echo "IPv4 firewall does not allow SSH port $p" >&2; bash "$dir/rollback.sh"; return 1; }
        ip6tables -C INITION_INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || { echo "IPv6 firewall does not allow SSH port $p" >&2; bash "$dir/rollback.sh"; return 1; }
    done < "$dir/ports"
    while read -r p; do printf 'Port %s\n' "$p"; done <<< "$ports" > /etc/ssh/sshd_config.d/00-inition-ports.conf
    if ! /usr/sbin/sshd -t; then bash "$dir/rollback.sh"; return 1; fi
    if [[ "$socket" == true ]]; then
        {
            printf '[Socket]\nListenStream=\n'
            while read -r p; do printf 'ListenStream=0.0.0.0:%s\nListenStream=[::]:%s\n' "$p" "$p"; done <<< "$ports"
        } > /etc/systemd/system/ssh.socket.d/90-inition-ports.conf
        systemd-analyze verify ssh.socket || { bash "$dir/rollback.sh"; return 1; }
        systemctl daemon-reload
        systemctl restart ssh.socket || { bash "$dir/rollback.sh"; return 1; }
    fi
    systemctl restart ssh.service || { bash "$dir/rollback.sh"; return 1; }
    for p in $ports; do
        ss -H -lnt "sport = :$p" | grep -q . || { echo "SSH listener missing on preserved port $p" >&2; bash "$dir/rollback.sh"; return 1; }
    done
    echo "SSH staged with old ports preserved. Confirm after a NEW login: bash $SCRIPT --confirm-ssh"
}

confirm_ssh() {
    [[ -f "$SSH_STATE" ]] || return 1
    local dir
    dir=$(cat "$SSH_STATE")
    bash "$INITION_SCRIPT" --confirm-firewall
    rm -f "$SSH_STATE"
    systemctl stop "$(cat "$dir/unit").timer"
    echo 'SSH migration confirmed; old ports deliberately retained. Remove old ports only as a separate audited operation.'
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
    --finalize-ssh-listener) apply_ssh_listener "${2:?port required}" "${3:?transaction required}" final ;;
    --stage-ssh-port) stage_ssh_port "${2:?port required}" ;;
    --confirm-ssh) confirm_ssh ;;
    --rollback-ssh) bash "$(cat "$SSH_STATE")/rollback.sh" ;;
    --add-ip) netplan_edit add-ip "${2:?interface}" "${3:?IP/CIDR}" ;;
    --del-ip) netplan_edit del-ip "${2:?interface}" "${3:?IP/CIDR}" ;;
    --gateway) netplan_edit gateway "${2:?interface}" "${3:?IPv4 gateway}" ;;
    --hostname) hostnamectl set-hostname "${2:?hostname}" ;;
    *) echo 'Unknown operation' >&2; exit 2 ;;
esac
