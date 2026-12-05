#!/bin/bash
# Start script of the office PC. Runs as root inside its own container namespaces.
set -euo pipefail
umask 022
config=/run/xoc-office
data=/var/lib/xoc-office

# The IPS is this network's router. Nothing else needs NET_ADMIN.
ip route replace default via 10.20.70.1

# Host keys live in the data volume: an update does not change the PC's SSH identity.
install -d -m 0700 "$data"
[[ -f $data/ssh_host_ed25519_key ]] || ssh-keygen -q -t ed25519 -N '' -f "$data/ssh_host_ed25519_key"
[[ -f $data/ssh_host_rsa_key ]] || ssh-keygen -q -t rsa -b 3072 -N '' -f "$data/ssh_host_rsa_key"
install -d -m 0755 /run/sshd

# The lab account comes from the installer: a name and a password hash, never a password.
if [[ -f $config/username && -f $config/password.hash ]]; then
    account=$(<"$config/username")
    if [[ $account =~ ^[a-z][a-z0-9-]{1,30}$ ]]; then
        id "$account" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$account"
        [[ -d /home/$account ]] || { install -d -m 0750 "/home/$account"; cp -a /etc/skel/. "/home/$account/"; }
        chown -R "$account:$account" "/home/$account"
        printf '%s:%s\n' "$account" "$(<"$config/password.hash")" | chpasswd -e
        printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$account" > /etc/sudoers.d/90-xoc-office
        chmod 0440 /etc/sudoers.d/90-xoc-office
    fi
fi

install -d -m 0755 /var/log
touch /var/log/auth.log /var/log/syslog
chown syslog:adm /var/log/auth.log /var/log/syslog
[[ -f /var/log/btmp ]] || install -o root -g utmp -m 0660 /dev/null /var/log/btmp
[[ -f /var/log/wtmp ]] || install -o root -g utmp -m 0664 /dev/null /var/log/wtmp
rm -f /run/rsyslogd.pid
rsyslogd
cron

# The agent runs with the key the installer placed (after the Manager is up). The key can
# change later (a restore or a clear resets the Manager's registrations), so keep following it.
# After a restart of this container the key is unchanged, so the agent is also started whenever a
# key is in place and the agent is not running. A lock left by a stop that never finished would make
# every start refuse ("Another instance is locking this process"); nothing else runs the control
# script here before this loop, so an existing lock at this point is stale.
rm -rf /var/ossec/var/start-script-lock
# A live PID in the agent's PID file, with shell builtins only (no process per check; see siem/start.sh).
agent_running() {
    local file pid
    for file in /var/ossec/var/run/wazuh-agentd-*.pid; do
        [[ -f $file ]] || continue
        pid=
        read -r pid < "$file" || [[ -n $pid ]] || continue
        [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null && return 0
    done
    return 1
}
(
    while true; do
        if [[ -f $config/client.keys ]] && ! cmp -s "$config/client.keys" /var/ossec/etc/client.keys; then
            install -o root -g wazuh -m 0640 "$config/client.keys" /var/ossec/etc/client.keys
            /var/ossec/bin/wazuh-control restart || true
        elif [[ -s /var/ossec/etc/client.keys ]] && ! agent_running; then
            /var/ossec/bin/wazuh-control start || true
        fi
        sleep 15
    done
) >/var/log/xoc-office-agent.log 2>&1 &

# sshd and every session it starts run without NET_ADMIN and SETPCAP: sudo cannot change
# this PC's addresses, routes or packet filters.
exec setpriv --bounding-set -net_admin,-setpcap --inh-caps -net_admin,-setpcap /usr/sbin/sshd -D
