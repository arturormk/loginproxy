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
# Running it again upgrades the binaries, systemd units and documentation.
# Configuration files (loginproxy.yaml, the logrotate file, the NGINX
# snippet) are installed only if missing and never changed: if one differs
# from the new version, the diff is shown with the command to edit it. It
# never touches an MFA key or your NGINX sites. Restarting after an upgrade
# happens only with --start, and only after the new binaries accept the
# configuration.
set -euo pipefail

usage() {
    cat <<'EOF'
usage: quickstart.sh [--start] [--mfa-key] [--no-test] [--yes] [--dry-run]

  --start     enable and start LoginProxy and its backup timer (restart it if
              it is running), after the configuration check passes
  --mfa-key   create /etc/loginproxy/mfa.key if missing (needed by realms with
              authentication: password+totp or totp)
  --no-test   skip the end-to-end check of the built binaries
  --yes       do not ask for confirmation before each step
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

# --- Program files and configuration files --------------------------------

TMPD=$(mktemp -d)
trap '[ -n "$TMPD" ] && rm -rf -- "$TMPD"' EXIT

# installed_copy DEST: copies the installed DEST to $TMPD/current, and
# prints missing, unreadable or present.
installed_copy() {
    if ! root_test -e "$1"; then echo missing
    elif root_cat "$1" >"$TMPD/current" 2>/dev/null; then echo present
    else echo unreadable
    fi
}

# print_diff OLD NEW OLD_LABEL NEW_LABEL
print_diff() {
    diff -u --label "$3" --label "$4" "$1" "$2" | sed 's/^/      /' || true
}

# install_program SRC DEST: a file that belongs to LoginProxy itself, such
# as a systemd unit, always replaced by the new version. If the installed
# one differs, the differences are shown first: local changes to a unit
# belong in a drop-in (systemctl edit), which upgrades leave alone.
install_program() {
    local src=$1 dest=$2
    if [ "$PLAN" -eq 0 ] && [ "$(installed_copy "$dest")" = present ] && ! cmp -s "$TMPD/current" "$src"; then
        note "$dest differs from the new version, which replaces it:"
        [ "$DRY" -eq 1 ] || print_diff "$TMPD/current" "$src" "installed: $dest" "new: ${src#"$SRC"/}"
        note "keep local changes in a drop-in instead: systemctl edit $(basename "$dest")"
    fi
    as_root install -m 0644 -o root -g root "$src" "$dest"
}

# install_conf SRC DEST MODE OWNER GROUP: a configuration file, installed
# only if missing. An existing one is never changed: if it differs from the
# new version, the differences are shown with the command to edit it.
CONF_DIFFERS=0
install_conf() {
    local src=$1 dest=$2
    if [ "$PLAN" -eq 1 ]; then
        printf '    # install -m %s -o %s -g %s %s %s   (only if missing)\n' "$3" "$4" "$5" "$src" "$dest"
        return 0
    fi
    case $(installed_copy "$dest") in
        missing)
            as_root install -m "$3" -o "$4" -g "$5" "$src" "$dest"
            return 0 ;;
        unreadable)
            note "$dest exists, but could not be read to compare it; left as it is"
            return 0 ;;
    esac
    if cmp -s "$TMPD/current" "$src"; then
        note "$dest is the same as the new version"
        return 0
    fi
    CONF_DIFFERS=1
    note "$dest exists and differs from the new version; it is left as it is:"
    print_diff "$TMPD/current" "$src" "installed: $dest" "new: ${src#"$SRC"/}"
    note "to take changes from the new version, edit it by hand:"
    note "    sudoedit $dest"
    note "the new version is $src"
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

install_programs() { # DEPLOYMENT.md, "Installing"
    as_root install -m 0755 "$SRC/bin/loginproxy" "$SRC/bin/loginproxyctl" "$BIN/"
    as_root install -d -m 0750 -o root -g "$USER_" "$ETC"
    as_root install -d -m 0700 -o "$USER_" -g "$USER_" "$STATE"
    local u
    for u in loginproxy.service loginproxy-backup.service loginproxy-backup.timer; do
        install_program "$SRC/deploy/systemd/$u" "$UNITS/$u"
    done
    as_root systemctl daemon-reload
    as_root install -d -m 0755 "$DOC"
    as_root install -m 0644 "$SRC"/README.md "$SRC"/LICENSE "$SRC"/docs/*.md "$DOC/"
}

install_configuration() {
    install_conf "$SRC/loginproxy.example.yaml" "$CONF" 0640 root "$USER_"
    if [ -d /etc/logrotate.d ]; then
        install_conf "$SRC/deploy/logrotate/loginproxy" /etc/logrotate.d/loginproxy 0644 root root
    fi
    if [ -d /etc/nginx ]; then
        as_root install -d -m 0755 /etc/nginx/snippets
        install_conf "$SRC/deploy/nginx/loginproxy-common.conf" /etc/nginx/snippets/loginproxy-common.conf 0644 root root
        # The site configuration is an example with placeholder hosts and
        # no certificates: installed where NGINX does not load it, so that
        # it cannot break "nginx -t".
        install_conf "$SRC/deploy/nginx/loginproxy.conf" "$ETC/nginx-example.conf" 0644 root root
    fi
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
step required "install the binaries, systemd units and documentation" install_programs
step optional "install the configuration files that are missing" install_configuration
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
if [ "$CONF_DIFFERS" -eq 1 ]; then
    say "configuration files differ from the new version"
    note "they were left as they are; see the differences above, and check after editing them"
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
