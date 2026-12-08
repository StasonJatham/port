#!/bin/sh
ZDOTDIR="${ZDOTDIR:-$HOME}" sh <<'PORT_INSTALL' &&
set -eu

system=$(uname -s)
arch=$(uname -m)
case "$system:$arch" in
    Darwin:arm64|Darwin:x86_64)
        if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
            arch=aarch64
        fi
        target="$arch-apple-darwin"
        ;;
    Linux:x86_64|Linux:aarch64|Linux:armv7l|Linux:armv8l|Linux:i?86)
        case "$arch" in
            armv?l) arch=armv7 ;;
            i?86) arch=i686 ;;
        esac
        target="$arch-unknown-linux-musl"
        [ "$arch" != armv7 ] || target="${target}eabihf"
        ;;
    *) printf 'No port release for %s %s\n' "$system" "$arch" >&2; exit 1 ;;
esac

bin="$HOME/.local/bin"
mkdir -p "$bin"
if [ -d "$bin/port" ]; then
    printf 'Cannot install port over the directory %s\n' "$bin/port" >&2
    exit 1
fi
stage=$(mktemp -d "$bin/.port-install.XXXXXXXX")
trap 'rm -rf "$stage"' 0
trap 'exit 1' HUP INT TERM
url="https://github.com/StasonJatham/port/releases/latest/download/port-$target"
curl -fsSL --retry 2 -o "$stage/port" "$url"
expected=$(curl -fsSL --retry 2 "$url.sha256")
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$stage/port")
else
    actual=$(shasum -a 256 "$stage/port")
fi
if [ "${actual%% *}" != "$expected" ]; then
    printf 'The port download failed SHA-256 verification\n' >&2
    exit 1
fi
chmod 755 "$stage/port"
"$stage/port" --version
mv -f "$stage/port" "$bin/port"

add_path() {
    line='case "${PATH-}" in "$HOME/.local/bin"|"$HOME/.local/bin":*) ;; *) export PATH="$HOME/.local/bin${PATH:+:$PATH}" ;; esac'
    if ! grep -Fxq "$line" "$1" 2>/dev/null; then
        printf '\n%s\n' "$line" >> "$1"
    fi
}

login_shell=${SHELL:-sh}
profile="$HOME/.profile"
case "${login_shell##*/}" in
    zsh) profile="${ZDOTDIR:-$HOME}/.zshrc" ;;
    bash)
        add_path "$HOME/.bashrc"
        if [ -f "$HOME/.bash_profile" ]; then
            profile="$HOME/.bash_profile"
        elif [ -f "$HOME/.bash_login" ]; then
            profile="$HOME/.bash_login"
        fi
        ;;
esac
add_path "$profile"
printf 'Installed %s\n' "$bin/port"
PORT_INSTALL
case "${PATH-}" in
    "$HOME/.local/bin"|"$HOME/.local/bin":*) ;;
    *) export PATH="$HOME/.local/bin${PATH:+:$PATH}" ;;
esac
