#!/usr/bin/env bash
# exaguard-collect.sh - capture an ExaGuard evidence bundle with no Python.
#
# Exadata storage cells are appliances: you are not supposed to install
# software on them, and the cell image may not carry Python 3.9. This script
# gathers exactly the evidence `exaguard collect` gathers, using only bash and
# the commands already on the rack, so the bundle can be copied off and
# analysed anywhere with `exaguard scan --bundle DIR`.
#
# The key list mirrors COMMAND_PLAN and FILE_PLAN in exaguard/core/collector.py.
# tests/test_collectors.py fails the build if the two drift apart.
#
# Usage:  exaguard-collect.sh [-t SECONDS] DEST_DIR
#
# Read-only: it runs list/status commands and reads config files. It changes
# nothing on the host. Run it as root (or celladmin on a cell) so cellcli,
# ipmitool and /etc/ssh/sshd_config are readable; anything it cannot read is
# simply left out of the bundle and reported as "not evaluated" by the scan.

set -u
umask 077   # the bundle is close to a config dump of the rack - keep it private

COLLECTOR_VERSION="0.1.0"
TIMEOUT=30

usage() {
    echo "usage: $0 [-t SECONDS] DEST_DIR" >&2
    exit 2
}

while getopts ":t:h" opt; do
    case "$opt" in
        t) TIMEOUT="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
case "$TIMEOUT" in ''|*[!0-9]*) echo "timeout must be a whole number of seconds" >&2; exit 2 ;; esac

DEST="$1"
mkdir -p -- "$DEST" || { echo "cannot create $DEST" >&2; exit 2; }

# key|command (argv, space separated - no shell metacharacters by design)
COMMANDS=(
    "imageinfo|imageinfo"
    "cell_detail|cellcli -e list cell detail"
    "cell_users|cellcli -e list cellusers detail"
    "cell_roles|cellcli -e list role detail"
    "cell_griddisk|cellcli -e list griddisk attributes name,asmmodestatus,status"
    "cell_keys|cellcli -e list key detail"
    "dbserver_detail|dbmcli -e list dbserver detail"
    "ibstat|ibstat"
    "crs_status|crsctl check crs"
    "ip_link|ip -o link"
    "selinux|getenforce"
    "firewalld|firewall-cmd --state"
    "iptables|iptables -S"
    "auditctl|auditctl -s"
    "rpm_openssl|openssl version"
    "listening|ss -tulnp"
    "chrony|chronyc tracking"
    "ilom_users|ipmitool user list 1"
)

# key|path ($TNS_ADMIN and $ORACLE_HOME are expanded below, not by the shell)
FILES=(
    "sshd_config|/etc/ssh/sshd_config"
    "passwd|/etc/passwd"
    "login_defs|/etc/login.defs"
    "pwquality|/etc/security/pwquality.conf"
    "sysctl|/etc/sysctl.conf"
    "listener_ora|\$TNS_ADMIN/listener.ora"
    "sqlnet_ora|\$TNS_ADMIN/sqlnet.ora"
    "init_params|\$ORACLE_HOME/dbs/initparams.ora"
    "cellinit|/opt/oracle/cell/cellsrv/deploy/config/cellinit.ora"
    "exadata_conf|/opt/oracle.cellos/cell.conf"
)

# Same lookup as exaguard.core.platform_info.which: PATH first, then the
# usual Oracle install roots, because cron and sudo strip PATH on many racks.
find_cmd() {
    local name="$1" dir
    if command -v -- "$name" >/dev/null 2>&1; then
        command -v -- "$name"
        return 0
    fi
    # /usr/sbin and /sbin are extra: sudo without -i often drops them.
    for dir in "${ORACLE_HOME:+$ORACLE_HOME/bin}" /opt/oracle/cell/cellsrv/bin \
               /usr/local/bin /opt/oracle.SupportTools /usr/sbin /sbin; do
        [ -n "$dir" ] && [ -x "$dir/$name" ] && { echo "$dir/$name"; return 0; }
    done
    return 1
}

expand_path() {
    local p="$1" base
    # shellcheck disable=SC2016  # the literal "$TNS_ADMIN" prefix is matched on purpose
    case "$p" in
        '$TNS_ADMIN'*)
            base="${TNS_ADMIN:-}"
            [ -z "$base" ] && [ -n "${ORACLE_HOME:-}" ] && base="$ORACLE_HOME/network/admin"
            [ -z "$base" ] && return 1
            p="$base${p#\$TNS_ADMIN}" ;;
        '$ORACLE_HOME'*)
            [ -z "${ORACLE_HOME:-}" ] && return 1
            p="$ORACLE_HOME${p#\$ORACLE_HOME}" ;;
    esac
    printf '%s\n' "$p"
}

run_limited() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$@"
    else
        "$@"
    fi
}

written=0
attempted=()

for entry in "${COMMANDS[@]}"; do
    key="${entry%%|*}"
    cmdline="${entry#*|}"
    attempted+=("$key")
    read -r -a argv <<< "$cmdline"
    exe="$(find_cmd "${argv[0]}")" || continue
    argv[0]="$exe"
    out="$DEST/$key.txt"
    err="$(mktemp)"
    run_limited "${argv[@]}" >"$out" 2>"$err" </dev/null
    # Match the Python collector: fall back to stderr when stdout is empty
    # (getenforce and firewall-cmd report some states only on stderr).
    [ -s "$out" ] || cat "$err" >"$out"
    rm -f -- "$err"
    if [ -s "$out" ]; then written=$((written + 1)); else rm -f -- "$out"; fi
done

for entry in "${FILES[@]}"; do
    key="${entry%%|*}"
    attempted+=("$key")
    path="$(expand_path "${entry#*|}")" || continue
    [ -f "$path" ] && [ -r "$path" ] || continue
    if cp -- "$path" "$DEST/$key.txt" && [ -s "$DEST/$key.txt" ]; then
        written=$((written + 1))
    else
        rm -f -- "$DEST/$key.txt"
    fi
done

json_str() {   # minimal JSON string escaping for hostnames and uname output
    local s="${1//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '"%s"' "${s//[$'\t\r\n']/ }"
}

keys_json=""
for k in $(printf '%s\n' "${attempted[@]}" | sort); do
    keys_json+="${keys_json:+, }\"$k\""
done

cat >"$DEST/manifest.json" <<EOF
{
  "generated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "tool_version": "collector-sh $COLLECTOR_VERSION",
  "host": {
    "hostname": $(json_str "$(hostname 2>/dev/null || uname -n)"),
    "os_name": $(json_str "$(uname -s)"),
    "os_release": $(json_str "$(uname -r)"),
    "machine": $(json_str "$(uname -m)")
  },
  "files": $written,
  "keys_attempted": [$keys_json]
}
EOF

echo "captured $written evidence file(s) to $DEST"
if [ "$written" -eq 0 ]; then
    echo "nothing was collectable here - run this on an Exadata compute node or storage cell"
else
    echo "copy it off the rack and analyse it with: exaguard scan --bundle $DEST"
fi
