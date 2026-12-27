#!/usr/bin/env bash
# Called by install.sh only after dedicated VM checks and SIEM module selection.
set -Eeuo pipefail
umask 077
release=$1
runtime=$2
plan_name=$3
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt_options=(-o DPkg::Lock::Timeout=120 -o Acquire::Retries=3)
install -d -m 0700 /etc/xocrange /var/lib/xocrange/siem /var/lib/xocrange/osquery /var/log/xocrange/osquery
install -d -m 0755 /etc/apt/keyrings
touch /var/lib/xocrange/telemetry-owned
if ! dpkg-query -W -f='${Status}' sysmonforlinux 2>/dev/null | grep -qx 'install ok installed'; then
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 \
        https://packages.microsoft.com/config/ubuntu/26.04/packages-microsoft-prod.deb \
        -o /var/lib/xocrange/packages-microsoft-prod.deb
    dpkg -i /var/lib/xocrange/packages-microsoft-prod.deb
fi
if ! dpkg-query -W -f='${Status}' osquery 2>/dev/null | grep -qx 'install ok installed'; then
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 https://pkg.osquery.io/deb/pubkey.gpg \
        -o /etc/apt/keyrings/xocrange-osquery.asc
    printf '%s\n' 'deb [arch=amd64 signed-by=/etc/apt/keyrings/xocrange-osquery.asc] https://pkg.osquery.io/deb deb main' \
        > /etc/apt/sources.list.d/xocrange-osquery.list
    # umask 077 would leave the key unreadable to apt's unprivileged gpgv (_apt).
    chmod 0644 /etc/apt/keyrings/xocrange-osquery.asc /etc/apt/sources.list.d/xocrange-osquery.list
fi
apt_retry "${apt_options[@]}" update
missing=()
for package in auditd osquery sysmonforlinux; do
    if [[ $(dpkg-query -W -f='${Status}' "$package" 2>/dev/null || true) != 'install ok installed' ]]; then missing+=("$package"); fi
done
if ((${#missing[@]})); then apt_retry "${apt_options[@]}" install -y --no-install-recommends "${missing[@]}"; fi
# Operator-edited telemetry configuration survives updates (like a dpkg conffile): the shipped file
# replaces the installed one only when the installed one is missing or still equals the file this
# installer shipped last time. Otherwise the new shipped version is written beside it as .dist.
shipped_record=/var/lib/xocrange/telemetry-shipped
install -d -m 0700 "$shipped_record"
install_conffile() {
    local source=$1 target=$2 record=$shipped_record/$(basename "$2").sha256
    local new current shipped
    new=$(sha256sum "$source" | cut -d' ' -f1)
    if [[ -f $target ]]; then
        current=$(sha256sum "$target" | cut -d' ' -f1)
        shipped=$(cat "$record" 2>/dev/null || true)
        if [[ $current != "$new" && -n $shipped && $current != "$shipped" ]]; then
            install -m 0600 "$source" "$target.dist"
            printf '[xOC] Keeping operator-edited %s; the shipped version is %s.dist\n' "$target" "$target"
            return
        fi
        # Installations from before this record existed: replaced as before, but the old file is kept.
        if [[ $current != "$new" && -z $shipped ]]; then install -m 0600 "$target" "$target.previous"; fi
    fi
    install -m 0600 "$source" "$target"
    printf '%s\n' "$new" > "$record"; chmod 0600 "$record"
}
install_conffile "$release/components/siem/osquery.conf" /etc/xocrange/osquery.conf
install_conffile "$release/components/siem/sysmon.xml" /etc/xocrange/sysmon.xml
cat > /etc/systemd/system/xocrange-osquery.service <<'EOF'
[Unit]
Description=xOC Core osquery metadata schedule
After=network.target
[Service]
ExecStart=/opt/osquery/bin/osqueryd --config_path=/etc/xocrange/osquery.conf --pidfile=/var/lib/xocrange/osquery/osquery.pidfile --database_path=/var/lib/xocrange/osquery/osquery.db --logger_plugin=filesystem --logger_stderr=false
Restart=on-failure
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now xocrange-osquery.service
systemctl restart xocrange-osquery.service
install -d -m 2755 /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
journalctl --flush
# Sysmon's eBPF perf ring buffer needs high-order contiguous pages. On a host
# with a full page cache the first start can fail with ENOMEM ("Telemetry
# failed to start", exit 6) and succeed a few seconds later; compact memory and
# retry instead of failing the whole transaction. Still fail closed.
start_sysmon() {
    local attempt
    for attempt in 1 2 3 4 5; do
        if "$@" && systemctl is-active --quiet sysmon.service; then return 0; fi
        echo "Sysmon did not start (attempt $attempt); compacting memory and retrying" >&2
        { echo 1 > /proc/sys/vm/compact_memory; } 2>/dev/null || true
        sleep 5
        set -- systemctl restart sysmon.service
    done
    return 1
}
# A unit left behind without its program (Sysmon removed by hand) is not an installed Sysmon: install it again.
if systemctl cat sysmon.service >/dev/null 2>&1 && [[ -x /opt/sysmon/sysmon ]]; then
    start_sysmon systemctl enable --now sysmon.service
    sysmon -c /etc/xocrange/sysmon.xml
else
    start_sysmon sysmon -accepteula -i /etc/xocrange/sysmon.xml
fi
systemctl enable sysmon.service
systemctl enable auditd.service
# On Ubuntu 26.04 auditd Wants a non-persistent audit-rules oneshot. Starting
# an already active auditd can re-run that loader concurrently with our updates.
if ! systemctl is-active --quiet auditd.service; then systemctl start auditd.service; fi
for ((attempt=0; attempt<30; attempt++)); do
    audit_job=$(systemctl show audit-rules.service --property=Job --value 2>/dev/null || true)
    [[ -z $audit_job || $audit_job == 0 ]] && break
    sleep 1
done
[[ -z $audit_job || $audit_job == 0 ]] || { printf 'Audit rule loader did not finish\n' >&2; exit 2; }
# Add only xOC's rules; never flush the host audit rules or change immutable mode.
python3 "$release/scripts/configure-audit.py" "$release/components/siem/audit.rules" --output /etc/audit/rules.d/70-xocrange.rules
cat > /etc/systemd/system/xocrange-collector.service <<EOF
[Unit]
Description=xOC Core durable collection and Wazuh decoding
Requires=xocrange-core.service
After=xocrange-core.service auditd.service sysmon.service xocrange-osquery.service
PartOf=xocrange-core.service
[Service]
ExecStart=$runtime/bin/xoc --root $release siem collect --plan $plan_name
Restart=on-failure
RestartSec=5
UMask=0077
Environment=PYTHONDONTWRITEBYTECODE=1
[Install]
WantedBy=xocrange-core.service
EOF
# ADR-0008: serves sockets only for installed, entitled modules that require
# evidence-query; with none it exits at once and stays inactive.
cat > /etc/systemd/system/xocrange-evidence.service <<EOF
[Unit]
Description=xOC read-only evidence sockets for entitled modules
Requires=xocrange-core.service
After=xocrange-core.service xocrange-collector.service
PartOf=xocrange-core.service
[Service]
ExecStart=$runtime/bin/xoc --root $release evidence serve
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
Environment=PYTHONDONTWRITEBYTECODE=1
[Install]
WantedBy=xocrange-core.service
EOF
systemctl daemon-reload
systemctl enable --now xocrange-collector.service
systemctl enable --now xocrange-evidence.service
