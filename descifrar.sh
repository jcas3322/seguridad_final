#!/bin/sh
# decrypt_documents.sh - descifrar archivo creado por encrypt_documents.sh
# Uso: decrypt_documents.sh [IN_FILE] [DEST_DIR] [KEYHEX]
# Ejemplo:
# decrypt_documents.sh "$HOME/Documents.tar.gz.enc" "$HOME/Documents_restored" "0ffae240dfe...72d2"

set -eu

IN_FILE=${1:-"$HOME/Documents.tar.gz.enc"}
DEST_DIR=${2:-"$HOME/Documents_decrypted"}
KEYHEX=${3:-"0ffae240dfea7241d5f64b043b53a436bfeec30fe4c94455ab285441c47172d2"}

command -v openssl >/dev/null 2>&1 || { echo "openssl no encontrado. Instala openssl."; exit 1; }
command -v dd >/dev/null 2>&1 || { echo "dd no encontrado."; exit 1; }
command -v wc >/dev/null 2>&1 || { echo "wc no encontrado."; exit 1; }
command -v mktemp >/dev/null 2>&1 || { echo "mktemp no encontrado."; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "tar no encontrado."; exit 1; }

if [ ! -f "$IN_FILE" ]; then
  echo "Archivo de entrada no encontrado: $IN_FILE"; exit 1
fi

# derivar claves
ENC_KEY=$(printf '%senc' "$KEYHEX" | openssl dgst -sha256 -binary | xxd -p -c 256)
MAC_KEY=$(printf '%smac' "$KEYHEX" | openssl dgst -sha256 -binary | xxd -p -c 256)

TMPDIR=${TMPDIR:-/tmp}
IV_BIN="$(mktemp "$TMPDIR/iv.XXXXXX")"
CIPH_TMP="$(mktemp "$TMPDIR/ciph.XXXXXX")"
HMAC_TMP="$(mktemp "$TMPDIR/hmac.XXXXXX")"
CALC_HMAC="$(mktemp "$TMPDIR/calc_hmac.XXXXXX")"
trap 'rm -f "$IV_BIN" "$CIPH_TMP" "$HMAC_TMP" "$CALC_HMAC"' EXIT

# tamaños: IV=16 bytes, HMAC-SHA256=32 bytes
filesize=$(wc -c < "$IN_FILE" | tr -d ' \n')
if [ "$filesize" -le 48 ]; then
  echo "Archivo demasiado pequeño o corrupto"; exit 1
fi
cipher_len=$((filesize - 16 - 32))

# extraer
dd if="$IN_FILE" of="$IV_BIN" bs=1 count=16 2>/dev/null
dd if="$IN_FILE" of="$CIPH_TMP" bs=1 skip=16 count="$cipher_len" 2>/dev/null
dd if="$IN_FILE" of="$HMAC_TMP" bs=1 skip=$((16 + cipher_len)) count=32 2>/dev/null

# calcular HMAC sobre IV||CIPHERTEXT y comparar
(
  cat "$IV_BIN"
  cat "$CIPH_TMP"
) | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$MAC_KEY" -binary > "$CALC_HMAC"

# comparación segura básica (bytewise)
if ! cmp -s "$CALC_HMAC" "$HMAC_TMP"; then
  echo "FALLÓ: el HMAC no coincide. Archivo corrupto o clave incorrecta."; exit 2
fi

# si ok, descifrar y extraer tar
mkdir -p "$DEST_DIR"
chmod 700 "$DEST_DIR" || true

# Descifrar: openssl -d y extraer tar
openssl enc -d -aes-256-cbc -K "$ENC_KEY" -iv "$(xxd -p -c 256 "$IV_BIN")" -nosalt -in "$CIPH_TMP" | tar -xz -C "$DEST_DIR"

echo "Archivo descifrado y extraído en: $DEST_DIR"

