#!/bin/sh

# Shared release installer helpers for RayLimit.
# The top-level release archive is expected to contain:
#   raylimit
#   README.md
#   LICENSE
#   VERSION
#   scripts/install.sh
#   scripts/update.sh
#   scripts/uninstall.sh
#   scripts/installer-common.sh

RAYLIMIT_APP_NAME=${RAYLIMIT_APP_NAME:-raylimit}
RAYLIMIT_MANIFEST_NAME=${RAYLIMIT_MANIFEST_NAME:-install.env}
RAYLIMIT_CHECKSUM_NAME=${RAYLIMIT_CHECKSUM_NAME:-SHA256SUMS}

raylimit_log() {
    printf '%s\n' "$*"
}

raylimit_warn() {
    printf 'warning: %s\n' "$*" >&2
}

raylimit_die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

raylimit_resolve_self_path() {
    self_path=$1
    case "$self_path" in
        */*)
            candidate=$self_path
            ;;
        *)
            candidate=$(command -v "$self_path" 2>/dev/null || true)
            [ -n "$candidate" ] || candidate=$self_path
            ;;
    esac

    case "$candidate" in
        /*)
            printf '%s\n' "$candidate"
            ;;
        *)
            printf '%s/%s\n' "$(pwd -P)" "$candidate"
            ;;
    esac
}

raylimit_finalize_layout_defaults() {
    : "${DESTDIR:=}"
    : "${PREFIX:=/usr/local}"
    : "${SYSCONFDIR:=/etc}"
    : "${DATADIR:=$PREFIX/share}"
    : "${BINDIR:=$PREFIX/bin}"
    : "${RAYLIMIT_ETC_DIR:=$SYSCONFDIR/raylimit}"
    : "${RAYLIMIT_SHARE_DIR:=$DATADIR/raylimit}"
    : "${RAYLIMIT_PACKAGE_DIR:=$RAYLIMIT_SCRIPT_ROOT}"
    : "${RAYLIMIT_BINARY_PATH:=}"
    : "${RAYLIMIT_NO_SUDO:=0}"
    : "${RAYLIMIT_SKIP_CHECKSUM:=0}"
    # The daemon's rules live here; systemd's StateDirectory uses the same
    # path, so the two must agree.
    : "${RAYLIMIT_STATE_DIR:=/var/lib/raylimit}"
    : "${RAYLIMIT_UNIT_DIR:=$SYSCONFDIR/systemd/system}"
    # 1 writes the systemd unit and starts the daemon. 0 installs only the
    # command, for hosts without systemd or anyone who runs the daemon by
    # other means.
    : "${RAYLIMIT_INSTALL_SERVICE:=1}"
    : "${RAYLIMIT_START_SERVICE:=1}"
}

# raylimit_strip_destdir removes a leading DESTDIR from a path, so a caller
# that passes the staged path instead of the logical one does not end up
# with DESTDIR twice.
raylimit_strip_destdir() {
    path=$1
    if [ -n "$DESTDIR" ] && [ "$DESTDIR" != "/" ]; then
        case "$path" in
            "$DESTDIR"/*)
                path=${path#"$DESTDIR"}
                ;;
        esac
    fi
    printf '%s\n' "$path"
}

raylimit_stage_path() {
    logical_path=$1
    case "$logical_path" in
        /*)
            printf '%s%s\n' "$DESTDIR" "$(raylimit_strip_destdir "$logical_path")"
            ;;
        *)
            if [ -n "$DESTDIR" ]; then
                printf '%s/%s\n' "$DESTDIR" "$logical_path"
            else
                printf '%s\n' "$logical_path"
            fi
            ;;
    esac
}

raylimit_detect_platform() {
    RAYLIMIT_PLATFORM=$(uname -s 2>/dev/null || printf 'unknown')
    RAYLIMIT_ARCH=$(uname -m 2>/dev/null || printf 'unknown')
    if [ "$RAYLIMIT_PLATFORM" != "Linux" ]; then
        raylimit_die "RayLimit release scripts currently support Linux only (detected $RAYLIMIT_PLATFORM/$RAYLIMIT_ARCH)"
    fi
}

raylimit_require_file() {
    path=$1
    [ -f "$path" ] || raylimit_die "required file is missing: $path"
}

raylimit_require_dir() {
    path=$1
    [ -d "$path" ] || raylimit_die "required directory is missing: $path"
}

raylimit_require_package_file() {
    name=$1
    path=$RAYLIMIT_PACKAGE_DIR/$name
    raylimit_require_file "$path"
    printf '%s\n' "$path"
}

raylimit_verify_package_checksums() {
    if [ "$RAYLIMIT_SKIP_CHECKSUM" = "1" ]; then
        raylimit_warn "skipping release checksum verification (requested via --skip-checksum)"
        return 0
    fi

    checksum_path=$RAYLIMIT_PACKAGE_DIR/$RAYLIMIT_CHECKSUM_NAME
    if [ ! -f "$checksum_path" ]; then
        raylimit_die "release checksum file is missing: $checksum_path (rerun with --skip-checksum to bypass verification)"
    fi

    if ! command -v sha256sum >/dev/null 2>&1; then
        raylimit_die "sha256sum is required to verify the release package; install coreutils or rerun with --skip-checksum"
    fi

    raylimit_log "Verifying release checksums ($RAYLIMIT_CHECKSUM_NAME)"
    if ! (
        cd "$RAYLIMIT_PACKAGE_DIR" >/dev/null 2>&1 &&
            sha256sum -c "$RAYLIMIT_CHECKSUM_NAME" >/dev/null
    ); then
        raylimit_die "release checksum verification failed; the package may be corrupt or tampered with"
    fi
}

raylimit_validate_release_package() {
    raylimit_require_dir "$RAYLIMIT_PACKAGE_DIR"
    raylimit_require_package_file README.md >/dev/null
    raylimit_require_package_file LICENSE >/dev/null
    raylimit_require_package_file VERSION >/dev/null
    raylimit_require_package_file scripts/update.sh >/dev/null
    raylimit_require_package_file scripts/uninstall.sh >/dev/null
    raylimit_require_package_file scripts/installer-common.sh >/dev/null
    raylimit_require_package_file packaging/raylimit.service >/dev/null
    raylimit_verify_package_checksums
}

raylimit_read_package_version() {
    version_file=$(raylimit_require_package_file VERSION)
    version=$(sed -n '1p' "$version_file" | tr -d '\r')
    [ -n "$version" ] || version=unknown
    printf '%s\n' "$version"
}

raylimit_find_package_binary() {
    if [ -n "$RAYLIMIT_BINARY_PATH" ]; then
        candidate=$RAYLIMIT_BINARY_PATH
    elif [ -f "$RAYLIMIT_PACKAGE_DIR/$RAYLIMIT_APP_NAME" ]; then
        candidate=$RAYLIMIT_PACKAGE_DIR/$RAYLIMIT_APP_NAME
    elif [ -f "$RAYLIMIT_PACKAGE_DIR/bin/$RAYLIMIT_APP_NAME" ]; then
        candidate=$RAYLIMIT_PACKAGE_DIR/bin/$RAYLIMIT_APP_NAME
    else
        raylimit_die "could not find $RAYLIMIT_APP_NAME in $RAYLIMIT_PACKAGE_DIR; expected ./raylimit or ./bin/raylimit, or use --binary or --package-dir"
    fi

    raylimit_require_file "$candidate"
    [ -x "$candidate" ] || raylimit_die "binary is not executable: $candidate"
    printf '%s\n' "$candidate"
}

raylimit_nearest_existing_parent() {
    path=$1
    if [ -d "$path" ]; then
        candidate=$path
    else
        candidate=$(dirname "$path")
    fi

    while [ ! -e "$candidate" ] && [ "$candidate" != "/" ]; do
        candidate=$(dirname "$candidate")
    done

    printf '%s\n' "$candidate"
}

raylimit_target_writable() {
    target=$1
    if [ -e "$target" ]; then
        # The target already exists; probe it directly. For a symlink this
        # follows the link to the real file that mv/cp will write through.
        [ -w "$target" ]
        return
    fi

    parent=$(raylimit_nearest_existing_parent "$target")
    # Resolve symlinks on the nearest existing parent so a writable-looking
    # link that points at a read-only location is judged by its real target.
    if command -v readlink >/dev/null 2>&1; then
        resolved=$(readlink -f "$parent" 2>/dev/null || true)
        [ -n "$resolved" ] && parent=$resolved
    fi
    [ -w "$parent" ]
}

# Reports success when the logical path lives under a conventional system
# location (/usr, /etc, /var). Installs into these trees default to requiring
# elevated privileges even when a writability probe looks permissive, because
# the cost of a spurious sudo prompt is far lower than a failed mv mid-install.
raylimit_is_system_path() {
    case "$1" in
        /usr|/usr/*|/etc|/etc/*|/var|/var/*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

raylimit_maybe_reexec_with_sudo() {
    if [ "$(id -u)" -eq 0 ] || [ "$RAYLIMIT_NO_SUDO" = "1" ]; then
        return 0
    fi

    need_sudo=0
    while [ "$#" -gt 0 ]; do
        if raylimit_is_system_path "$1" || ! raylimit_target_writable "$1"; then
            need_sudo=1
        fi
        shift
    done

    [ "$need_sudo" -eq 1 ] || return 0

    if command -v sudo >/dev/null 2>&1; then
        raylimit_log "Re-running with sudo for system installation paths."
        exec sudo env \
            DESTDIR="$DESTDIR" \
            PREFIX="$PREFIX" \
            SYSCONFDIR="$SYSCONFDIR" \
            DATADIR="$DATADIR" \
            BINDIR="$BINDIR" \
            RAYLIMIT_ETC_DIR="$RAYLIMIT_ETC_DIR" \
            RAYLIMIT_STATE_DIR="$RAYLIMIT_STATE_DIR" \
            RAYLIMIT_UNIT_DIR="$RAYLIMIT_UNIT_DIR" \
            RAYLIMIT_INSTALL_SERVICE="$RAYLIMIT_INSTALL_SERVICE" \
            RAYLIMIT_START_SERVICE="$RAYLIMIT_START_SERVICE" \
            RAYLIMIT_KEEP_STATE="${RAYLIMIT_KEEP_STATE:-0}" \
            RAYLIMIT_SHARE_DIR="$RAYLIMIT_SHARE_DIR" \
            RAYLIMIT_PACKAGE_DIR="$RAYLIMIT_PACKAGE_DIR" \
            RAYLIMIT_BINARY_PATH="$RAYLIMIT_BINARY_PATH" \
            RAYLIMIT_NO_SUDO=1 \
            RAYLIMIT_SKIP_CHECKSUM="$RAYLIMIT_SKIP_CHECKSUM" \
            sh "$RAYLIMIT_SELF_PATH"
    fi

    raylimit_die "write access is required for the selected install paths; rerun with sudo or choose writable directories"
}

raylimit_ensure_dir() {
    dir=$1
    mkdir -p "$dir" || raylimit_die "failed to create directory: $dir"
}

raylimit_install_file() {
    src=$1
    dst=$2
    mode=$3
    dst_dir=$(dirname "$dst")
    tmp=

    raylimit_require_file "$src"
    raylimit_ensure_dir "$dst_dir"

    tmp=$(mktemp "$dst_dir/.${RAYLIMIT_APP_NAME}.tmp.XXXXXX") || raylimit_die "failed to create temporary file in $dst_dir"
    if ! cp "$src" "$tmp"; then
        rm -f "$tmp"
        raylimit_die "failed to copy $src into $dst_dir"
    fi
    if ! chmod "$mode" "$tmp"; then
        rm -f "$tmp"
        raylimit_die "failed to set mode $mode on temporary file for $dst"
    fi
    if ! mv "$tmp" "$dst"; then
        rm -f "$tmp"
        raylimit_die "failed to move temporary file into place at $dst"
    fi
}

raylimit_write_manifest() {
    manifest_path=$1
    version=$2
    tmp=
    manifest_dir=$(dirname "$manifest_path")

    raylimit_ensure_dir "$manifest_dir"
    tmp=$(mktemp "$manifest_dir/.${RAYLIMIT_MANIFEST_NAME}.tmp.XXXXXX") || raylimit_die "failed to create temporary manifest"
    # Emit each entry with printf so the values are written verbatim. The values
    # are layout paths derived from caller-supplied flags; they are NOT evaluated
    # by the shell here and MUST be read back as literal strings.
    {
        printf '%s\n' '# RayLimit installation manifest.'
        printf '%s\n' '# Values are stored literally and are not evaluated when read back.'
        printf '%s=%s\n' RAYLIMIT_VERSION "$version"
        printf '%s=%s\n' RAYLIMIT_PLATFORM "$RAYLIMIT_PLATFORM"
        printf '%s=%s\n' RAYLIMIT_ARCH "$RAYLIMIT_ARCH"
        printf '%s=%s\n' RAYLIMIT_BINARY "$BINDIR/$RAYLIMIT_APP_NAME"
        printf '%s=%s\n' RAYLIMIT_SHARE_DIR "$RAYLIMIT_SHARE_DIR"
        printf '%s=%s\n' RAYLIMIT_ETC_DIR "$RAYLIMIT_ETC_DIR"
        printf '%s=%s\n' RAYLIMIT_STATE_DIR "$RAYLIMIT_STATE_DIR"
        printf '%s=%s\n' RAYLIMIT_UNIT_PATH "$RAYLIMIT_UNIT_DIR/raylimit.service"
    } >"$tmp" || {
        rm -f "$tmp"
        raylimit_die "failed to write manifest contents"
    }
    chmod 0644 "$tmp" || {
        rm -f "$tmp"
        raylimit_die "failed to set manifest permissions"
    }
    mv "$tmp" "$manifest_path" || {
        rm -f "$tmp"
        raylimit_die "failed to install manifest at $manifest_path"
    }
}

raylimit_load_manifest() {
    manifest_path=$1
    RAYLIMIT_MANIFEST_VERSION=
    RAYLIMIT_MANIFEST_PLATFORM=
    RAYLIMIT_MANIFEST_ARCH=
    RAYLIMIT_MANIFEST_BINARY=
    RAYLIMIT_MANIFEST_SHARE_DIR=
    RAYLIMIT_MANIFEST_ETC_DIR=
    RAYLIMIT_MANIFEST_STATE_DIR=
    RAYLIMIT_MANIFEST_UNIT_PATH=

    raylimit_require_file "$manifest_path"
    manifest_cr=$(printf '\r')
    while IFS='=' read -r key value; do
        # Tolerate manifests saved with CRLF line endings by stripping a
        # trailing carriage return from both the key and the value.
        key=${key%"$manifest_cr"}
        value=${value%"$manifest_cr"}
        case "$key" in
            ''|\#*)
                continue
                ;;
            RAYLIMIT_VERSION)
                # shellcheck disable=SC2034  # read back by update.sh/uninstall.sh after sourcing
                RAYLIMIT_MANIFEST_VERSION=$value
                ;;
            RAYLIMIT_PLATFORM)
                RAYLIMIT_MANIFEST_PLATFORM=$value
                ;;
            RAYLIMIT_ARCH)
                RAYLIMIT_MANIFEST_ARCH=$value
                ;;
            RAYLIMIT_BINARY)
                RAYLIMIT_MANIFEST_BINARY=$value
                ;;
            RAYLIMIT_SHARE_DIR)
                RAYLIMIT_MANIFEST_SHARE_DIR=$value
                ;;
            RAYLIMIT_ETC_DIR)
                RAYLIMIT_MANIFEST_ETC_DIR=$value
                ;;
            RAYLIMIT_STATE_DIR)
                # shellcheck disable=SC2034  # read back by update.sh/uninstall.sh after sourcing
                RAYLIMIT_MANIFEST_STATE_DIR=$value
                ;;
            RAYLIMIT_UNIT_PATH)
                # shellcheck disable=SC2034  # read back by update.sh/uninstall.sh after sourcing
                RAYLIMIT_MANIFEST_UNIT_PATH=$value
                ;;
        esac
    done <"$manifest_path"
}

raylimit_warn_if_manifest_platform_differs() {
    if [ -n "$RAYLIMIT_MANIFEST_PLATFORM" ] && [ "$RAYLIMIT_MANIFEST_PLATFORM" != "$RAYLIMIT_PLATFORM" ]; then
        raylimit_warn "installation manifest records platform $RAYLIMIT_MANIFEST_PLATFORM but current host reports $RAYLIMIT_PLATFORM"
    fi
    if [ -n "$RAYLIMIT_MANIFEST_ARCH" ] && [ "$RAYLIMIT_MANIFEST_ARCH" != "$RAYLIMIT_ARCH" ]; then
        raylimit_warn "installation manifest records architecture $RAYLIMIT_MANIFEST_ARCH but current host reports $RAYLIMIT_ARCH"
    fi
}

raylimit_apply_manifest_layout() {
    [ -n "$RAYLIMIT_MANIFEST_BINARY" ] || raylimit_die "installation manifest is missing RAYLIMIT_BINARY"
    [ -n "$RAYLIMIT_MANIFEST_SHARE_DIR" ] || raylimit_die "installation manifest is missing RAYLIMIT_SHARE_DIR"
    [ -n "$RAYLIMIT_MANIFEST_ETC_DIR" ] || raylimit_die "installation manifest is missing RAYLIMIT_ETC_DIR"

    BINDIR=$(dirname "$RAYLIMIT_MANIFEST_BINARY")
    PREFIX=$(dirname "$BINDIR")
    RAYLIMIT_SHARE_DIR=$RAYLIMIT_MANIFEST_SHARE_DIR
    DATADIR=$(dirname "$RAYLIMIT_SHARE_DIR")
    RAYLIMIT_ETC_DIR=$RAYLIMIT_MANIFEST_ETC_DIR
    SYSCONFDIR=$(dirname "$RAYLIMIT_ETC_DIR")
}

raylimit_remove_file_if_present() {
    path=$1
    if [ -e "$path" ] || [ -L "$path" ]; then
        rm -f "$path" || raylimit_die "failed to remove $path"
    fi
}

raylimit_remove_dir_if_empty() {
    path=$1
    if [ -d "$path" ]; then
        rmdir "$path" 2>/dev/null || true
    fi
}

raylimit_manifest_default_path() {
    printf '%s\n' "$(raylimit_stage_path "$RAYLIMIT_SHARE_DIR/$RAYLIMIT_MANIFEST_NAME")"
}

raylimit_find_manifest_for_current_script() {
    if [ -f "$RAYLIMIT_SCRIPT_DIR/$RAYLIMIT_MANIFEST_NAME" ]; then
        printf '%s\n' "$RAYLIMIT_SCRIPT_DIR/$RAYLIMIT_MANIFEST_NAME"
        return 0
    fi

    script_parent=$(dirname "$RAYLIMIT_SCRIPT_DIR")
    if [ -f "$script_parent/$RAYLIMIT_MANIFEST_NAME" ]; then
        printf '%s\n' "$script_parent/$RAYLIMIT_MANIFEST_NAME"
        return 0
    fi

    staged_manifest=$(raylimit_manifest_default_path)
    if [ -f "$staged_manifest" ]; then
        printf '%s\n' "$staged_manifest"
        return 0
    fi

    return 1
}

# raylimit_render_unit writes the systemd unit with this install's binary and
# state directory filled in. The template carries placeholders instead of
# paths so one file serves every prefix.
raylimit_render_unit() {
    template=$1
    dest=$2
    binary=$3
    state_dir=$4
    tmp=
    dest_dir=$(dirname "$dest")

    raylimit_ensure_dir "$dest_dir"
    tmp=$(mktemp "$dest_dir/.raylimit.service.tmp.XXXXXX") || raylimit_die "failed to create temporary unit in $dest_dir"
    if ! sed -e "s|__RAYLIMIT_BINARY__|$binary|g" -e "s|__RAYLIMIT_STATE_DIR__|$state_dir|g" "$template" >"$tmp"; then
        rm -f "$tmp"
        raylimit_die "failed to render the systemd unit from $template"
    fi
    if grep -q '__RAYLIMIT_' "$tmp"; then
        rm -f "$tmp"
        raylimit_die "the rendered systemd unit still has an unfilled placeholder"
    fi
    if ! chmod 0644 "$tmp"; then
        rm -f "$tmp"
        raylimit_die "failed to set permissions on the systemd unit"
    fi
    if ! mv "$tmp" "$dest"; then
        rm -f "$tmp"
        raylimit_die "failed to install the systemd unit at $dest"
    fi
}

# raylimit_systemctl runs systemctl only when systemd really is PID 1. In a
# container, a staging root, or a host with another init system there is
# nothing to enable, and the unit is simply left in place.
raylimit_systemctl() {
    [ -d /run/systemd/system ] || return 1
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl "$@"
}

# raylimit_install_service renders and installs the unit, then enables and
# starts it when systemd is running on the host. state_dest is where the
# state directory is created on disk and state_dir is the path the service
# will use; they differ only under DESTDIR, where the host must not be
# touched.
#
# It always ends by saying what became of the service. An operator who has
# just upgraded must not be left to guess whether a daemon is now running.
raylimit_install_service() {
    template=$1
    unit_dest=$2
    binary=$3
    state_dir=$4
    state_dest=${5:-$state_dir}
    unit_name=$(basename "$unit_dest")

    raylimit_ensure_dir "$state_dest"
    raylimit_render_unit "$template" "$unit_dest" "$binary" "$state_dir"
    raylimit_log "  service:    $unit_dest"

    # A staging root has no running systemd to talk to, and DESTDIR paths do
    # not exist on the host anyway.
    if [ -n "$DESTDIR" ]; then
        raylimit_log "  service is installed in the staging root and not enabled here"
        return 0
    fi

    if ! raylimit_systemctl daemon-reload; then
        raylimit_warn "systemd is not running here; the unit is installed but not enabled"
        return 0
    fi
    if [ "$RAYLIMIT_START_SERVICE" = "1" ]; then
        if raylimit_systemctl enable --now "$unit_name"; then
            raylimit_log "  service is enabled and started; the daemon comes up at boot"
        else
            raylimit_warn "could not enable $unit_name; enable it with: systemctl enable --now $unit_name"
        fi
    else
        raylimit_log "  service is installed but not started; start it with: systemctl enable --now $unit_name"
    fi
}

# raylimit_service_is_enabled reports whether the unit is enabled on this
# host. False when systemd is not running or DESTDIR is set.
raylimit_service_is_enabled() {
    [ -z "$DESTDIR" ] || return 1
    raylimit_systemctl is-enabled --quiet "$1"
}

# raylimit_service_exists reports whether the unit file is installed on
# this host, which is not the same as the one in a staging root.
raylimit_service_exists() {
    [ -z "$DESTDIR" ] && [ -e "/etc/systemd/system/$1" ]
}

# raylimit_remove_service stops and disables the daemon, then removes its
# unit. Removing an installation must not leave a running daemon behind.
raylimit_remove_service() {
    unit_dest=$1
    unit_name=$(basename "$unit_dest")

    if [ -e "$unit_dest" ] || [ -L "$unit_dest" ]; then
        if [ -z "$DESTDIR" ] && raylimit_systemctl disable --now "$unit_name"; then
            raylimit_systemctl daemon-reload || true
        fi
        raylimit_remove_file_if_present "$unit_dest"
    fi
}
