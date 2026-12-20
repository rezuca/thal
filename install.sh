#!/usr/bin/env sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
THAL_PY="$REPO_DIR/thal.py"

if [ ! -f "$THAL_PY" ]; then
  echo "Error: thal.py not found in $REPO_DIR" >&2
  exit 1
fi

chmod +x "$THAL_PY"

# Pick bin directory (Termux $PREFIX/bin or ~/.local/bin)
if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
  BIN_DIR="$PREFIX/bin"
else
  BIN_DIR="$HOME/.local/bin"
  mkdir -p "$BIN_DIR"
fi

cat > "$BIN_DIR/thal" <<EOF
#!/usr/bin/env sh
exec python3 "$THAL_PY" "\$@"
EOF
chmod +x "$BIN_DIR/thal"
echo "Installed CLI wrapper: $BIN_DIR/thal"

# Initialize starter rules if not present
if [ ! -f "$HOME/.thal/rules.json" ]; then
  python3 "$THAL_PY" rules init
fi

# Register Termux Android Share-Sheet hooks when running on Android/Termux
if [ -d "/data/data/com.termux" ] || [ -n "${TERMUX_VERSION:-}" ]; then
  python3 "$THAL_PY" install
  echo "Termux Share-Sheet hooks ready. Share any link, text, or screenshot -> Termux."
else
  echo "Non-Termux environment detected. Run 'thal share "hello"' to test."
fi
