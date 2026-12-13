#!/usr/bin/env bash
set -euo pipefail

if [[ $(uname -s) != Linux || $EUID != 0 ]]; then
    printf '%s\n' '请在 Linux 服务器上以 root 身份运行。' >&2
    exit 1
fi

install_dir=/opt/inition
archive_url=https://codeload.github.com/Lee-Bluce/inition-project/tar.gz/refs/heads/main

if [[ ! -e $install_dir ]]; then
    mkdir -p -- /opt
    stage_dir=$(mktemp -d /opt/.inition-install.XXXXXXXX)
    trap 'rm -rf -- "$stage_dir"' EXIT
    archive="$stage_dir/inition.tar.gz"

    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --output "$archive" "$archive_url"
    else
        wget -O "$archive" "$archive_url"
    fi

    mkdir -- "$stage_dir/project"
    tar -xzf "$archive" -C "$stage_dir/project" --strip-components=1 \
        --no-same-owner --no-same-permissions \
        inition-project-main/inition \
        inition-project-main/runtime/inition.sh \
        inition-project-main/runtime/Linux_tools.sh
    chmod 755 "$stage_dir/project/inition"
    bash -n "$stage_dir/project/inition"
    bash -n "$stage_dir/project/runtime/inition.sh"
    bash -n "$stage_dir/project/runtime/Linux_tools.sh"
    mv -T -n -- "$stage_dir/project" "$install_dir"
    rm -rf -- "$stage_dir"
    trap - EXIT
fi

if [[ ! -x $install_dir/inition || ! -f $install_dir/runtime/inition.sh || ! -f $install_dir/runtime/Linux_tools.sh ]]; then
    printf '安装目录不完整，请检查 %s\n' "$install_dir" >&2
    exit 1
fi

exec "$install_dir/inition" "$@"
