#!/usr/bin/env bash
# PLAN is set in a subshell on purpose (see step), so that listing a step
# changes nothing: shellcheck's notes about it do not apply.
# shellcheck disable=SC2030,SC2031
# Build LoginProxy and install it on this Linux server as docs/DEPLOYMENT.md
# describes:
#
#   - builds the binaries as you (never as root), and runs the end-to-end
#     check against them (examples/deployment/check.sh)
#   - creates the loginproxy system user, and lets NGINX reach its socket
#   - installs the binaries, the systemd units (service and daily backup),
#     the logrotate file, the NGINX snippet and the documentation
#   - installs the example configuration, unless one exists, and validates
#     it as the service user
#   - optionally creates the MFA key, and starts or restarts the service
#
# Before each step it shows the commands it will run and asks for
# confirmation: y runs the step, n skips it (or stops, if later steps need
# it), q quits. --yes answers yes to every step.
#
# Run it from a checkout, as an ordinary user with sudo, or as root:
#
#     ./quickstart.sh                 # install; start nothing
#     ./quickstart.sh --start         # ...and enable and (re)start LoginProxy
#     ./quickstart.sh --dry-run       # print what would be done
#
# Running it again upgrades the binaries. When a configuration file it
# installs (loginproxy.yaml, the systemd units, the logrotate file, the NGINX
# snippet) already exists and differs, it shows the diff and asks whether to
# keep it, overwrite it or edit it; a replaced file is saved first under
# /etc/loginproxy/replaced/. With --yes it keeps loginproxy.yaml and
# replaces the others. It never touches an MFA key or your NGINX sites.
# Restarting after an upgrade happens only with --start, and only after the
# new binaries accept the configuration.
set -euo pipefail

usage() {
    cat <<'EOF'
usage: quickstart.sh [--start] [--mfa-key] [--no-test] [--yes] [--dry-run]

  --start     enable and start LoginProxy and its backup timer (restart it if
              it is running), after the configuration check passes
  --mfa-key   create /etc/loginproxy/mfa.key if missing (needed by realms with
              authentication: password+totp or totp)
  --no-test   skip the end-to-end check of the built binaries
  --yes       do not ask for confirmation before each step; for configuration
              files that exist and differ, keep loginproxy.yaml and replace
              the others (saving them under /etc/loginproxy/replaced/)
  --dry-run   print the commands that change the system, run none of them
EOF
}

START=0 MFA_KEY=0 TEST=1 YES=0 DRY=0
for arg in "$@"; do
    case $arg in
        --start) START=1 ;;
        --mfa-key) MFA_KEY=1 ;;
        --no-test) TEST=0 ;;
        --yes|-y) YES=1 ;;
        --dry-run) DRY=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=/usr/local/bin
ETC=/etc/loginproxy
CONF=$ETC/loginproxy.yaml
STATE=/var/lib/loginproxy
DOC=/usr/share/doc/loginproxy
UNITS=/etc/systemd/system
USER_=loginproxy

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'quickstart: %s\n' "$*" >&2; exit 1; }

# PLAN is set while a step is only being listed for confirmation: the
# command wrappers print instead of running, and notes are silent.
PLAN=0
note() { [ "$PLAN" -eq 1 ] || printf '    %s\n' "$*"; }
listing() { [ "$DRY" -eq 1 ] || [ "$PLAN" -eq 1 ]; }

# Privileged commands go through as_root: sudo unless already root.
if [ "$(id -u)" -eq 0 ]; then SUDO=(); else SUDO=(sudo); fi
as_root() {
    if listing; then printf '    # %s\n' "$*"; return 0; fi
    "${SUDO[@]}" "$@"
}
# root_test and root_cat see the filesystem as root does: /etc/loginproxy
# is not searchable by ordinary users, so a plain [ -e ] would miss an
# existing configuration. A dry run uses sudo only if it needs no password.
root_test() {
    if [ "$(id -u)" -eq 0 ]; then test "$@"
    elif [ "$DRY" -eq 1 ]; then sudo -n test "$@" 2>/dev/null || test "$@"
    else sudo test "$@"; fi
}
root_cat() {
    if [ "$(id -u)" -eq 0 ]; then cat -- "$1"
    elif [ "$DRY" -eq 1 ]; then sudo -n cat -- "$1" 2>/dev/null || cat -- "$1"
    else sudo cat -- "$1"; fi
}
as_service() { # as the loginproxy user
    if listing; then printf '    # (as %s) %s\n' "$USER_" "$*"; return 0; fi
    if [ "$(id -u)" -eq 0 ]; then runuser -u "$USER_" -- "$@"; else sudo -u "$USER_" "$@"; fi
}
# Building as root would leave root-owned files in the checkout and the Go
# cache: under sudo, build as the user who ran sudo.
BUILDER=$(id -un)
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then BUILDER=$SUDO_USER; fi
as_builder() {
    if [ "$PLAN" -eq 1 ]; then printf '    # (as %s) %s\n' "$BUILDER" "$*"; return 0; fi
    if [ "$BUILDER" != "$(id -un)" ]; then
        runuser -u "$BUILDER" -- env PATH="$PATH" "$@"
    else
        "$@"
    fi
}

# confirm QUESTION: yes or no from the terminal; q quits.
confirm() {
    local answer
    while true; do
        printf '%s [y/N/q] ' "$1" >/dev/tty
        read -r answer </dev/tty || die "no answer; nothing more was done"
        case ${answer,,} in
            y|yes) return 0 ;;
            ''|n|no) return 1 ;;
            q|quit) die "stopped at your request" ;;
        esac
    done
}

# step KIND TITLE FUNCTION: shows the step's commands and asks before
# running it. KIND is "required" when later steps depend on it, so that
# declining it stops the script, or "optional" when it can be skipped.
step() {
    local kind=$1 title=$2 fn=$3
    say "$title"
    if [ "$YES" -eq 1 ] || [ "$DRY" -eq 1 ]; then
        "$fn"
        return 0
    fi
    # List the commands without running them; in a subshell, so that
    # nothing the step sets survives.
    (PLAN=1; "$fn")
    if confirm "    run this step?"; then
        "$fn"
    elif [ "$kind" = required ]; then
        die "the next steps need this one; stopped (nothing further was changed)"
    else
        printf '    skipped\n'
    fi
}

# --- Preconditions ---------------------------------------------------------

[ "$(uname -s)" = Linux ] || die "LoginProxy is deployed on Linux"
[ -d /run/systemd/system ] || die "systemd is not running; the deployment relies on its units"
if ! grep -qs '^module github.com/arturormk/loginproxy$' "$SRC/go.mod"; then
    die "run this script from a LoginProxy checkout"
fi
for c in make install useradd usermod getent; do
    command -v "$c" >/dev/null || die "$c is required"
done
if ! command -v go >/dev/null && [ -x /usr/local/go/bin/go ]; then
    export PATH=$PATH:/usr/local/go/bin
fi
command -v go >/dev/null || die "the Go toolchain is required (https://go.dev/dl/); go.mod asks for $(sed -n 's/^go //p' "$SRC/go.mod")"
if [ "$YES" -eq 0 ] && [ "$DRY" -eq 0 ] && ! { : </dev/tty; } 2>/dev/null; then
    die "no terminal to ask for confirmation on; rerun with --yes to proceed without asking"
fi
if [ ${#SUDO[@]} -gt 0 ] && [ "$DRY" -eq 0 ]; then
    command -v sudo >/dev/null || die "run as root, or install sudo"
    sudo -v || die "sudo is needed to install"
fi

# NGINX's user, if NGINX is installed: www-data on Debian and Ubuntu, nginx
# on Fedora, RHEL and Arch.
NGINX_USER=
if command -v nginx >/dev/null || [ -d /etc/nginx ]; then
    for u in www-data nginx http; do
        if getent passwd "$u" >/dev/null; then NGINX_USER=$u; break; fi
    done
fi

# --- Configuration files ---------------------------------------------------

TMPD=$(mktemp -d)
trap '[ -n "$TMPD" ] && rm -rf -- "$TMPD"' EXIT
STAMP=$(date +%Y%m%dT%H%M%S)
REPLACED=$ETC/replaced/$STAMP

# show_diff OLD NEW OLD_LABEL NEW_LABEL: a unified diff, through a pager
# when it does not fit on the screen.
show_diff() {
    local out=$TMPD/diff rows
    diff -u --label "$3" --label "$4" "$1" "$2" >"$out" || true
    rows=$(tput lines </dev/tty 2>/dev/null || echo 24)
    if [ "$(wc -l <"$out")" -gt $((rows - 6)) ] && command -v less >/dev/null; then
        less -FRX "$out" </dev/tty >/dev/tty
    else
        sed 's/^/    /' "$out"
    fi
}

# save_replaced DEST: keeps a copy of a file about to be replaced. Not next
# to it: systemd and logrotate would read a backup left in their
# directories.
save_replaced() {
    as_root install -d -m 0750 -o root -g "$USER_" "$ETC/replaced" "$REPLACED"
    as_root cp -p -- "$1" "$REPLACED/"
    note "the previous $1 is saved in $REPLACED/"
}

# install_conf SRC DEST MODE OWNER GROUP UNATTENDED installs a configuration
# file. If DEST exists and differs, it shows the diff and asks whether to
# keep it, overwrite it or edit it. UNATTENDED (keep or replace) is the
# choice made with --yes.
install_conf() {
    local src=$1 dest=$2 unattended=$6
    local inst=(install -m "$3" -o "$4" -g "$5")
    if [ "$PLAN" -eq 1 ]; then
        printf '    # %s %s %s
' "${inst[*]}" "$src" "$dest"
        return 0
    fi
    if ! root_test -e "$dest"; then
        as_root "${inst[@]}" "$src" "$dest"
        return 0
    fi
    local cur=$TMPD/current edited=$TMPD/edited ans
    if ! root_cat "$dest" >"$cur" 2>/dev/null; then
        note "$dest exists, but could not be read to compare; left as it is"
        return 0
    fi
    if cmp -s "$cur" "$src"; then
        note "$dest is up to date"
        return 0
    fi
    if [ "$DRY" -eq 1 ]; then
        note "$dest differs from the new version: you would be shown the diff and asked (with --yes: $unattended)"
        return 0
    fi
    if [ "$YES" -eq 1 ]; then
        if [ "$unattended" = replace ]; then
            save_replaced "$dest"
            as_root "${inst[@]}" "$src" "$dest"
            note "replaced $dest with the new version"
        else
            note "$dest differs from the new version ($src); kept"
        fi
        return 0
    fi

    printf '    %s differs from the new version:\n' "$dest"
    show_diff "$cur" "$src" "installed: $dest" "new: ${src#"$SRC"/}"
    rm -f -- "$edited"
    while true; do
        if [ -e "$edited" ]; then
            printf '    [i]nstall your edited version, [e]dit again, [d]iff it, [k]eep the installed file, [o]verwrite with the new one? [i/e/d/k/o/q] ' >/dev/tty
        else
            printf '    [k]eep the installed file, [o]verwrite it with the new one, [e]dit, [d]iff again? [K/o/e/d/q] ' >/dev/tty
        fi
        read -r ans </dev/tty || die "no answer; $dest was left as it is"
        case ${ans,,} in
            k|keep|'')
                if [ -z "$ans" ] && [ -e "$edited" ]; then continue; fi
                note "kept $dest"
                return 0 ;;
            o|overwrite)
                save_replaced "$dest"
                as_root "${inst[@]}" "$src" "$dest"
                note "replaced $dest with the new version"
                return 0 ;;
            e|edit)
                [ -e "$edited" ] || cp -- "$cur" "$edited"
                note "editing a copy of $dest; the new version, for reference, is $src"
                # Split into words, for settings such as "code --wait".
                local editor
                read -ra editor <<<"${VISUAL:-${EDITOR:-vi}}"
                "${editor[@]}" "$edited" </dev/tty >/dev/tty ||
                    note "the editor exited with an error"
                show_diff "$cur" "$edited" "installed: $dest" "edited" ;;
            d|diff)
                if [ -e "$edited" ]; then
                    show_diff "$cur" "$edited" "installed: $dest" "edited"
                else
                    show_diff "$cur" "$src" "installed: $dest" "new: ${src#"$SRC"/}"
                fi ;;
            i|install)
                [ -e "$edited" ] || continue
                save_replaced "$dest"
                as_root "${inst[@]}" "$edited" "$dest"
                note "installed your edited $dest"
                return 0 ;;
            q|quit) die "stopped at your request; $dest was left as it is" ;;
        esac
    done
}

# --- Steps -----------------------------------------------------------------

build() {
    if [ "$PLAN" -eq 1 ]; then as_builder make -C "$SRC" build; return 0; fi
    as_builder make -C "$SRC" --no-print-directory build >/dev/null
    note "$("$SRC/bin/loginproxy" -version)"
}

e2e() {
    if [ "$PLAN" -eq 1 ]; then as_builder "$SRC/examples/deployment/check.sh"; return 0; fi
    local log
    log=$(mktemp)
    if ! as_builder "$SRC/examples/deployment/check.sh" >"$log" 2>&1; then
        cat "$log" >&2
        rm -f "$log"
        die "the end-to-end check failed; nothing was installed"
    fi
    note "$(tail -1 "$log")"
    rm -f "$log"
}

service_user() { # DEPLOYMENT.md, "Users, groups and sockets"
    as_root useradd --system --home "$STATE" --shell /usr/sbin/nologin "$USER_"
}

nginx_group() {
    as_root usermod -aG "$USER_" "$NGINX_USER"
    note "added $NGINX_USER to group $USER_; restart NGINX for it to take effect"
}

install_files() { # DEPLOYMENT.md, "Installing"
    as_root install -m 0755 "$SRC/bin/loginproxy" "$SRC/bin/loginproxyctl" "$BIN/"
    as_root install -d -m 0750 -o root -g "$USER_" "$ETC"
    as_root install -d -m 0700 -o "$USER_" -g "$USER_" "$STATE"
    install_conf "$SRC/loginproxy.example.yaml" "$CONF" 0640 root "$USER_" keep
    local u
    for u in loginproxy.service loginproxy-backup.service loginproxy-backup.timer; do
        install_conf "$SRC/deploy/systemd/$u" "$UNITS/$u" 0644 root root replace
    done
    as_root systemctl daemon-reload
}

extras() {
    if [ -d /etc/logrotate.d ]; then
        install_conf "$SRC/deploy/logrotate/loginproxy" /etc/logrotate.d/loginproxy 0644 root root replace
    fi
    as_root install -d -m 0755 "$DOC"
    as_root install -m 0644 "$SRC"/README.md "$SRC"/LICENSE "$SRC"/docs/*.md "$DOC/"
}

nginx_files() {
    as_root install -d -m 0755 /etc/nginx/snippets
    install_conf "$SRC/deploy/nginx/loginproxy-common.conf" /etc/nginx/snippets/loginproxy-common.conf 0644 root root replace
    # The site configuration is an example with placeholder hosts and no
    # certificates: installed where NGINX does not load it, so that it
    # cannot break "nginx -t".
    install_conf "$SRC/deploy/nginx/loginproxy.conf" "$ETC/nginx-example.conf" 0644 root root replace
    note "adapt $ETC/nginx-example.conf into your NGINX site"
}

mfa_key() { # OPERATIONS.md, "Multi-factor authentication"
    as_root "$BIN/loginproxyctl" mfa keygen "$ETC/mfa.key"
    as_root chown "$USER_:$USER_" "$ETC/mfa.key"
    note "created $ETC/mfa.key; set mfa.key_file to it, and back it up apart from the databases"
}

CHECK_OK=0
check_config() {
    if as_service "$BIN/loginproxy" -check -config "$CONF"; then
        CHECK_OK=1
    else
        CHECK_OK=0
        note "the check failed: fix $CONF before starting LoginProxy"
    fi
}

RUNNING=0
systemctl is-active --quiet loginproxy 2>/dev/null && RUNNING=1
start() {
    as_root systemctl enable --quiet loginproxy loginproxy-backup.timer
    if [ "$RUNNING" -eq 1 ]; then
        as_root systemctl restart loginproxy
    else
        as_root systemctl start loginproxy
    fi
    as_root systemctl start loginproxy-backup.timer
    if ! listing; then
        systemctl is-active --quiet loginproxy || die "LoginProxy did not start: journalctl -u loginproxy"
        note "loginproxy is running; daily backups are scheduled"
    fi
}

step required "build the binaries ($(go version | awk '{print $3}'))" build
if [ "$TEST" -eq 1 ]; then
    step optional "end-to-end check of the built binaries" e2e
fi
if getent passwd "$USER_" >/dev/null; then
    say "service user"
    note "$USER_ exists"
else
    step required "create the service user $USER_" service_user
fi
if [ -n "$NGINX_USER" ]; then
    if id -nG "$NGINX_USER" 2>/dev/null | tr ' ' '\n' | grep -qx "$USER_"; then
        say "NGINX's access to LoginProxy's sockets"
        note "$NGINX_USER is in group $USER_"
    else
        step optional "let NGINX ($NGINX_USER) reach LoginProxy's sockets" nginx_group
    fi
fi
step required "install the binaries, configuration and systemd units" install_files
step optional "install the logrotate file and the documentation" extras
if [ -d /etc/nginx ]; then
    step optional "install the NGINX snippet and example site" nginx_files
fi
if [ "$MFA_KEY" -eq 1 ]; then
    if root_test -e "$ETC/mfa.key"; then
        say "MFA key"
        note "$ETC/mfa.key exists; a key is never replaced"
    else
        step optional "create the MFA key $ETC/mfa.key" mfa_key
    fi
fi
step optional "check the configuration as $USER_" check_config
[ "$DRY" -eq 1 ] && CHECK_OK=1

if [ "$START" -eq 1 ]; then
    if [ "$CHECK_OK" -eq 1 ]; then
        if [ "$RUNNING" -eq 1 ]; then
            step optional "restart LoginProxy with the new binaries" start
        else
            step optional "enable and start LoginProxy and its backup timer" start
        fi
    else
        say "start"
        note "not started: the configuration check did not pass (or was skipped)"
    fi
elif [ "$RUNNING" -eq 1 ]; then
    note "LoginProxy is running the previous binaries: rerun with --start, or systemctl restart loginproxy"
fi

NGINX_STEP="Install NGINX, and point it at LoginProxy (deploy/nginx/loginproxy.conf)"
if [ -d /etc/nginx ]; then
    NGINX_STEP="Point NGINX at LoginProxy (see $ETC/nginx-example.conf), then
     nginx -t && systemctl reload nginx"
fi
cat <<EOF

Next steps (docs/DEPLOYMENT.md):
  1. Edit $CONF for your realms, session scopes,
     applications and routes; check it with:
       sudo -u $USER_ $BIN/loginproxy -check -config $CONF
  2. For each application with its own user (e.g. notes), let only
     LoginProxy reach its socket:  sudo usermod -aG notes $USER_
  3. $NGINX_STEP
  4. Start or restart:  ./quickstart.sh --start
  5. Create accounts:   sudo -u $USER_ loginproxyctl user create --realm REALM NAME
  6. Go through "Before going live" in docs/DEPLOYMENT.md.
EOF
