#!/bin/sh
# encrypt_documents.sh - cifrar carpeta usando KEYHEX -> AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC)
# Uso: encrypt_documents.sh [SRC_DIR] [OUT_FILE] [KEYHEX]
# Ejemplo:
#  encrypt_documents.sh "$HOME/Documents" "$HOME/Documents.tar.gz.enc" "0ffae240dfe...72d2"

set -eu

SRC_DIR=${1:-"$HOME/esp32"}
OUT_FILE=${2:-"$HOME/Documents.tar.gz.enc"}
KEYHEX=${3:-"0ffae240dfea7241d5f64b043b53a436bfeec30fe4c94455ab285441c47172d2"}

# requeridos
command -v openssl >/dev/null 2>&1 || { echo "openssl no encontrado. Instala openssl."; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "tar no encontrado."; exit 1; }
command -v mktemp >/dev/null 2>&1 || { echo "mktemp no encontrado."; exit 1; }
command -v dd >/dev/null 2>&1 || { echo "dd no encontrado."; exit 1; }
command -v wc >/dev/null 2>&1 || { echo "wc no encontrado."; exit 1; }

# directorio destino para archivos temporales
TMPDIR=${TMPDIR:-/tmp}
CIPH_TMP="$(mktemp "$TMPDIR/ciph.XXXXXX")"
HMAC_TMP="$(mktemp "$TMPDIR/hmac.XXXXXX")"
IV_BIN="$(mktemp "$TMPDIR/iv.XXXXXX")"
trap 'rm -f "$CIPH_TMP" "$HMAC_TMP" "$IV_BIN"' EXIT

# derivar claves (enc y mac) desde KEYHEX
# ENC_KEY = sha256(KEYHEX || "enc")
# MAC_KEY = sha256(KEYHEX || "mac")
ENC_KEY=$(printf '%senc' "$KEYHEX" | openssl dgst -sha256 -binary | xxd -p -c 256)
MAC_KEY=$(printf '%smac' "$KEYHEX" | openssl dgst -sha256 -binary | xxd -p -c 256)

# IV de 16 bytes (128 bits) en raw y hex
IVHEX=$(openssl rand -hex 16)
printf '%s' "$IVHEX" | xxd -r -p > "$IV_BIN"

echo "Cifrando $SRC_DIR ..."
# crear tar y cifrar a un fichero temporal
tar -C "$(dirname "$SRC_DIR")" -czf - "$(basename "$SRC_DIR")" | \
  openssl enc -aes-256-cbc -K "$ENC_KEY" -iv "$IVHEX" -nosalt -out "$CIPH_TMP"

# calcular HMAC-SHA256 sobre IV||CIPHERTEXT (usamos key en hex)
# para openssl HMAC con clave hexadecimal: -macopt hexkey:<hex>
(
  cat "$IV_BIN"
  cat "$CIPH_TMP"
) | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$MAC_KEY" -binary > "$HMAC_TMP"

# ensamblar: IV (raw) + ciphertext + hmac (raw)
cat "$IV_BIN" "$CIPH_TMP" "$HMAC_TMP" > "${OUT_FILE}.tmp"
mv "${OUT_FILE}.tmp" "$OUT_FILE"
chmod 600 "$OUT_FILE"

echo "Hecho. Archivo cifrado: $OUT_FILE"

