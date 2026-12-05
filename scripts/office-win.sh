#!/usr/bin/env bash
# office-win.sh - the Windows practice PC on the office network, in one go (ADR 0021).
# Run through the CLI:
#
#   sudo xoc windows install   # check, enroll agent, install Windows, move to office network, verify
#   sudo xoc windows status    # container, network, route, agent
#   sudo xoc windows remove    # remove the container (keeps the Windows disk)
#
# The screen opens from the Core page (4F office, "Windows 화면 열기") through the web terminal.
# Windows itself is never shipped: every install downloads the evaluation from Microsoft and Sysmon
# from Sysinternals; whoever runs this accepts their terms.
#
# Windows runs as a KVM virtual machine inside the dockurr/windows container (the kt66 way).
# The Core VM therefore needs nested virtualization (/dev/kvm inside the Core).
# Re-running "install" is safe: finished steps are skipped.
set -euo pipefail

NAME=${NAME:-xoc-windows01}                 # container
AGENT=${AGENT:-office-win01}                # Wazuh agent name
COMPUTER=${COMPUTER:-OFFICE-WIN01}          # Windows computer name (15 chars max)
IP=${IP:-10.20.70.10}                       # office network address reserved for Windows (ADR 0012)
GW=${GW:-10.20.70.1}                        # the IPS is the office network's router
MANAGER=${MANAGER:-10.20.32.100}            # Wazuh Manager seen from the office network
NET=${NET:-xoc-core-security-path_office}
SIEM=${SIEM:-xoc-core-security-path-siem-1}
VERSION=${VERSION:-11e}                     # Windows 11 Enterprise evaluation (90 days) from Microsoft
RAM_SIZE=${RAM_SIZE:-4G}
CPU_CORES=${CPU_CORES:-2}
DISK_SIZE=${DISK_SIZE:-48G}
IMAGE=${IMAGE:-dockurr/windows@sha256:16fd7c39a3e48bb946d29c59dc6015942e5b900a1fa5d7e5552053bfc48ee2ea}  # 6.06
STORAGE=${STORAGE:-/var/lib/xoc-windows}
OEM=${OEM:-/var/lib/xoc-windows-oem}
SHARE=${SHARE:-/var/lib/xoc-windows-share}  # \\host.lan\Data inside Windows
INSTALL_TIMEOUT=${INSTALL_TIMEOUT:-7200}

say()  { printf '\n[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
have() { docker inspect "$1" >/dev/null 2>&1; }

agent_line() { docker exec "$SIEM" /var/ossec/bin/agent_control -l | grep -E "Name: $AGENT," || true; }

networks_of() { docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$NAME"; }

core_cli() {
  # The installed Core's xoc command, release root and install plan, read from its service unit.
  local unit; unit=$(systemctl cat xocrange-core 2>/dev/null | grep -m1 '^ExecStart=') || die "xocrange-core service not found (is xOC Core installed?)"
  XOC_BIN=$(awk '{print $1}' <<<"${unit#ExecStart=}")
  XOC_ROOT=$(grep -oP -- '--root \K\S+' <<<"$unit")
  XOC_PLAN=$(grep -oP -- '--plan \K\S+' <<<"$unit")
}

preflight() {
  say "1/9 Preflight"
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ -c /dev/kvm ]] || die "/dev/kvm missing: enable nested virtualization for the Core VM (VMware: Virtualize Intel VT-x/EPT)"
  command -v docker >/dev/null || die "docker missing"
  docker network inspect "$NET" >/dev/null 2>&1 || die "office network $NET missing (xOC Core not running?)"
  [[ $(docker inspect -f '{{.State.Running}}' "$SIEM" 2>/dev/null) == true ]] || die "Manager container $SIEM is not running"
  local subnet; subnet=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$NET")
  [[ $subnet == 10.20.70.0/24 ]] || die "unexpected office subnet $subnet"
  if ! have "$NAME"; then
    local used; used=$(docker network inspect -f '{{range .Containers}}{{.IPv4Address}} {{end}}' "$NET")
    [[ " $used " == *" $IP/"* ]] && die "$IP is already used on $NET"
    local free_gb; free_gb=$(df -BG --output=avail /var/lib | tail -1 | tr -dc 0-9)
    (( free_gb >= 60 )) || die "need 60 GB free under /var/lib, have ${free_gb} GB"
  fi
  local avail_mb; avail_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
  echo "kvm ok, office $subnet, Manager up, memory available ${avail_mb} MB"
  (( avail_mb >= 4500 )) || echo "warning: less than 4.5 GB memory available; Windows gets $RAM_SIZE"
  WAZUH_VERSION=$(docker exec "$SIEM" /var/ossec/bin/wazuh-control info | grep -oP 'WAZUH_VERSION="v\K[0-9.]+')
  echo "Manager Wazuh $WAZUH_VERSION"
}

pull_image() {
  say "2/9 Image $IMAGE"
  docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull "$IMAGE"
}

enroll_agent() {
  say "3/9 Agent key for $AGENT (remote enrollment is off; the Core issues the key)"
  install -d -m 0700 "$OEM" "$STORAGE" "$SHARE"
  if [[ -f $SHARE/xoc-install-done.txt ]]; then echo "Windows already set up; key not needed"; return; fi
  core_cli
  "$XOC_BIN" --root "$XOC_ROOT" agents enroll --plan "$XOC_PLAN" --name "$AGENT" --output "$OEM/client.keys" >/dev/null
  chmod 0600 "$OEM/client.keys"
  # A reinstalled Windows reuses the key with fresh message counters; forget the old counters on the Manager.
  local id; id=$(agent_line | grep -oP 'ID: \K[0-9]+')
  [[ -n $id ]] && docker exec "$SIEM" rm -f "/var/ossec/queue/rids/$id"
  agent_line
}

fetch_msi() {
  MSI=wazuh-agent-$WAZUH_VERSION-1.msi
  say "4/9 $MSI"
  if [[ -f $OEM/$MSI ]]; then echo "present"; return; fi
  local tmp; tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/$MSI" "https://packages.wazuh.com/4.x/windows/$MSI"
  curl -fsSL "https://packages.wazuh.com/4.x/checksums/wazuh/$WAZUH_VERSION/$MSI.sha512" | sed 's#dist/##' > "$tmp/$MSI.sha512"
  (cd "$tmp" && sha512sum -c "$MSI.sha512")
  install -m 0600 "$tmp/$MSI" "$OEM/$MSI"
  rm -rf "$tmp"
}

fetch_sysmon() {
  say "4/9 Sysmon (Microsoft Sysinternals; Windows checks the signature before installing)"
  if [[ -f $OEM/Sysmon64.exe ]]; then echo "present"; return; fi
  local tmp; tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/Sysmon.zip" https://download.sysinternals.com/files/Sysmon.zip
  python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract("Sysmon64.exe", sys.argv[2])' "$tmp/Sysmon.zip" "$tmp"
  install -m 0600 "$tmp/Sysmon64.exe" "$OEM/Sysmon64.exe"
  sha256sum "$OEM/Sysmon64.exe"
  rm -rf "$tmp"
}

write_oem() {
  say "5/9 OEM files (setup.ps1 runs once at the end of Windows setup)"
  # dockurr/windows runs C:\OEM\install.bat after setup. CRLF line endings for Windows.
  printf '@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File C:\\OEM\\setup.ps1 > C:\\OEM\\setup.out 2>&1\r\n' > "$OEM/install.bat"

  sed -e "s/__MSI__/$MSI/" -e "s/__MANAGER__/$MANAGER/" -e "s/__AGENT__/$AGENT/" -e "s/__COMPUTER__/$COMPUTER/" \
      -e 's/$/\r/' > "$OEM/setup.ps1" <<'EOF'
# xOC office Windows PC: Wazuh agent (key issued by the Core), Sysmon, PowerShell logging, log channels.
$ErrorActionPreference = 'Continue'
$log = 'C:\OEM\setup.log'
function Log($m) { '[{0:u}] {1}' -f (Get-Date).ToUniversalTime(), $m | Out-File -Append -Encoding ascii $log }
Log 'start'

# 1. Wazuh agent. Remote enrollment is off on the Core, so the key is copied in below.
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i','C:\OEM\__MSI__','/qn','WAZUH_MANAGER=__MANAGER__','WAZUH_AGENT_NAME=__AGENT__','/l*v','C:\OEM\msi.log'
Log "msiexec exit $($p.ExitCode)"
$dir = 'C:\Program Files (x86)\ossec-agent'

# 2. Sysmon, only if the binary carries a valid Microsoft signature.
$sig = Get-AuthenticodeSignature 'C:\OEM\Sysmon64.exe'
Log "Sysmon64.exe signature $($sig.Status) $($sig.SignerCertificate.Subject)"
if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -like '*O=Microsoft Corporation*') {
  $s = Start-Process 'C:\OEM\Sysmon64.exe' -ArgumentList '-accepteula', '-i', 'C:\OEM\sysmon.xml' -Wait -PassThru -NoNewWindow `
         -RedirectStandardOutput 'C:\OEM\sysmon.out' -RedirectStandardError 'C:\OEM\sysmon.err'
  Log "sysmon install exit $($s.ExitCode)"
} else { Log 'ERROR Sysmon64.exe signature check failed: Sysmon not installed' }

# 3. PowerShell script block logging (event 4104).
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord
Log 'script block logging on'

# 3b. Clock. QEMU hands Windows the Core's UTC time (-rtc base=localtime in a UTC container).
#     Windows reads that clock as UTC and shows Korea Standard Time (applies from the restart in step 8/9).
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name RealTimeIsUniversal -Value 1 -Type QWord
Set-TimeZone -Id 'Korea Standard Time'
Log "clock: RTC as UTC, time zone $((Get-TimeZone).Id)"

# 4. Channels the agent reads, added inside the single <ossec_config> so the file stays one XML document.
$conf = Join-Path $dir 'ossec.conf'
$text = [IO.File]::ReadAllText($conf)
$add = ''
foreach ($ch in 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Windows Defender/Operational') {
  if ($text -notmatch [regex]::Escape("<location>$ch</location>")) {
    $add += "  <localfile>`r`n    <location>$ch</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n`r`n"
  }
}
if ($add) { $text = $text.Insert($text.LastIndexOf('</ossec_config>'), $add); [IO.File]::WriteAllText($conf, $text) }
try { [xml]$x = Get-Content -LiteralPath $conf -Raw; Log "localfile: $(($x.ossec_config.localfile | ForEach-Object location) -join ', ')" }
catch { Log "ERROR ossec.conf is not valid XML: $_" }

# 5. Key, service, computer name.
Copy-Item 'C:\OEM\client.keys' (Join-Path $dir 'client.keys') -Force
Remove-Item 'C:\OEM\client.keys' -Force
Set-Service WazuhSvc -StartupType Automatic
Start-Service WazuhSvc
Log "WazuhSvc $((Get-Service WazuhSvc).Status), Sysmon64 $((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status)"
Rename-Computer -NewName '__COMPUTER__' -Force -WarningAction SilentlyContinue
Log 'done (computer name applies after the next restart)'

# 6. Report to the Core through the container's share.
for ($i = 0; $i -lt 60 -and -not (Test-Path '\\host.lan\Data\'); $i++) { Start-Sleep 10 }
Copy-Item $log '\\host.lan\Data\install.log' -Force
'done' | Out-File -Encoding ascii '\\host.lan\Data\xoc-install-done.txt'
EOF

  # Sysmon: every process; network and DNS from programs attackers use; LSASS access; persistence keys; script/binary drops.
  cat > "$OEM/sysmon.xml" <<'EOF'
<Sysmon schemaversion="4.50">
  <HashAlgorithms>sha256</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessTerminate onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="end with">\powershell.exe</Image>
        <Image condition="end with">\pwsh.exe</Image>
        <Image condition="end with">\cmd.exe</Image>
        <Image condition="end with">\rundll32.exe</Image>
        <Image condition="end with">\regsvr32.exe</Image>
        <Image condition="end with">\mshta.exe</Image>
        <Image condition="end with">\certutil.exe</Image>
        <Image condition="end with">\bitsadmin.exe</Image>
        <Image condition="end with">\wscript.exe</Image>
        <Image condition="end with">\cscript.exe</Image>
        <Image condition="end with">\curl.exe</Image>
        <Image condition="begin with">C:\Users\</Image>
        <Image condition="begin with">C:\ProgramData\</Image>
        <Image condition="begin with">C:\Windows\Temp\</Image>
      </NetworkConnect>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="end with">\lsass.exe</TargetImage>
      </ProcessAccess>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <CreateRemoteThread onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
        <TargetFilename condition="contains">\Windows\System32\Tasks\</TargetFilename>
        <TargetFilename condition="contains">\AppData\Local\Temp\</TargetFilename>
        <TargetFilename condition="contains">\Downloads\</TargetFilename>
        <TargetFilename condition="begin with">C:\Users\Public\</TargetFilename>
        <TargetFilename condition="begin with">C:\Windows\Temp\</TargetFilename>
        <TargetFilename condition="contains">book2</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
        <TargetFilename condition="end with">.vbs</TargetFilename>
        <TargetFilename condition="end with">.hta</TargetFilename>
        <TargetFilename condition="end with">.dmp</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Winlogon\</TargetObject>
        <TargetObject condition="contains">\Image File Execution Options\</TargetObject>
        <TargetObject condition="contains">\CurrentControlSet\Services\</TargetObject>
        <TargetObject condition="contains">\Microsoft\Windows Defender\</TargetObject>
        <TargetObject condition="contains">\Environment\UserInitMprLogonScript</TargetObject>
        <TargetObject condition="contains">\Control\Lsa\</TargetObject>
        <TargetObject condition="contains">book2</TargetObject>
      </RegistryEvent>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <WmiEvent onmatch="exclude"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <DnsQuery onmatch="exclude">
        <QueryName condition="end with">.microsoft.com</QueryName>
        <QueryName condition="end with">.windowsupdate.com</QueryName>
        <QueryName condition="end with">.msftncsi.com</QueryName>
        <QueryName condition="end with">.windows.com</QueryName>
        <QueryName condition="end with">.bing.com</QueryName>
        <QueryName condition="is">wpad</QueryName>
      </DnsQuery>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessTampering onmatch="exclude"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
EOF
  sed -i 's/$/\r/' "$OEM/sysmon.xml"
  chmod 0600 "$OEM/install.bat" "$OEM/setup.ps1" "$OEM/sysmon.xml"
}

run_container() {
  say "6/9 Container $NAME (setup on the default bridge: the office network has no internet for the ISO download)"
  if have "$NAME"; then echo "exists: $(networks_of)"; return; fi
  # The wrapper keeps the IPS as default router whenever the container starts on the office network.
  # The label tells the Core installer this container is the optional Windows PC, not something unrelated (ADR 0021).
  docker run -d --name "$NAME" --hostname "$AGENT" \
    --label io.xocrange.optional=windows \
    --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN \
    -e VERSION="$VERSION" -e RAM_SIZE="$RAM_SIZE" -e CPU_CORES="$CPU_CORES" -e DISK_SIZE="$DISK_SIZE" \
    -v "$STORAGE:/storage" -v "$OEM:/oem" -v "$SHARE:/shared" \
    --stop-timeout 120 --restart unless-stopped \
    --entrypoint /bin/sh "$IMAGE" \
    -c "ip route replace default via $GW 2>/dev/null || true; exec /usr/bin/tini -s /run/entry.sh" >/dev/null
  echo "started"
}

wait_install() {
  say "7/9 Waiting for download and unattended setup (usually 20-40 min; progress: sudo xoc windows status)"
  local start=$SECONDS last=""
  until [[ -f $SHARE/xoc-install-done.txt ]]; do
    [[ $(docker inspect -f '{{.State.Running}}' "$NAME") == true ]] || { docker logs --tail 20 "$NAME"; die "container stopped"; }
    (( SECONDS - start < INSTALL_TIMEOUT )) || die "setup did not finish in ${INSTALL_TIMEOUT}s"
    local line; line=$(docker logs --tail 1 "$NAME" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
    [[ $line != "$last" ]] && { echo "  $line"; last=$line; }
    sleep 30
  done
  sed 's/\r$//' "$SHARE/install.log" 2>/dev/null | sed 's/^/  /'
  grep -q ERROR "$SHARE/install.log" && echo "WARNING: setup reported an error (see above)"
  rm -f "$OEM/client.keys"
}

move_to_office() {
  say "8/9 Office network $IP via $GW"
  local nets; nets=$(networks_of)
  if [[ " $nets " != *" $NET "* ]]; then
    docker network connect --ip "$IP" "$NET" "$NAME"
  fi
  if [[ " $nets " == *" bridge "* ]]; then
    docker network disconnect bridge "$NAME"
    # Restart so the container rebuilds its VM network on the office interface (also applies the new computer name).
    docker restart -t 120 "$NAME" >/dev/null
  fi
  docker exec "$NAME" ip route | grep -q "^default via $GW " || docker exec "$NAME" ip route replace default via "$GW"
  docker exec "$NAME" ip -4 -br addr show eth0
  docker exec "$NAME" ip route | grep '^default'
}

verify_agent() {
  say "9/9 Agent $AGENT -> Manager $MANAGER:1514"
  local i
  for i in $(seq 1 60); do
    agent_line | grep -q 'Active' && { agent_line; echo; echo "Windows practice PC is ready."; return; }
    sleep 10
  done
  agent_line
  die "agent not Active after 10 min (check: $0 status)"
}

status() {
  have "$NAME" || { echo "$NAME: not installed"; return; }
  docker ps -a --filter "name=^$NAME$" --format '{{.Names}}  {{.Status}}'
  echo "networks: $(networks_of)"
  docker exec "$NAME" ip route 2>/dev/null | grep '^default' || true
  [[ -f $SHARE/xoc-install-done.txt ]] && echo "setup: done" || echo "setup: in progress"
  agent_line
}


case ${1:-} in
  install) preflight; pull_image; enroll_agent; fetch_msi; fetch_sysmon; write_oem; run_container; wait_install; move_to_office; verify_agent ;;
  status)  status ;;
  remove)  docker stop -t 120 "$NAME" >/dev/null; docker rm "$NAME" >/dev/null && echo "removed $NAME (disk kept in $STORAGE)" ;;
  *) sed -n '2,12p' "$0"; exit 1 ;;
esac
