#!/usr/bin/env python3
"""
respaldo_cifrado.py

Crea un respaldo comprimido del directorio del usuario (home) y lo cifra.
Uso: python respaldo_cifrado.py

Notas de diseño:
- No modifica los archivos originales.
- Guarda la copia cifrada en el home del usuario con nombre respaldo-YYYYMMDD_HHMMSS.enc
- Crea una clave en ~/.respaldo_key (o %USERPROFILE%\.respaldo_key) con permisos 600.
- Si falta la dependencia 'cryptography' intenta instalarla automáticamente.
"""

import os
import sys
import shutil
import tarfile
import zipfile
import tempfile
import subprocess
import datetime
import getpass
from pathlib import Path
import stat
import base64

# ---- Utils ----
def ensure_cryptography():
    try:
        import cryptography  # noqa: F401
        from cryptography.fernet import Fernet  # noqa: F401
        return True
    except Exception:
        print("[*] Dependencia 'cryptography' no encontrada. Intentando instalarla...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
        except Exception:
            pass
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "cryptography"])
            # reintentar import
            from cryptography.fernet import Fernet  # noqa: F401
            print("[+] 'cryptography' instalada correctamente.")
            return True
        except Exception as e:
            print("[!] No se pudo instalar 'cryptography'. Error:", e)
            return False

def generate_and_store_key(key_path: Path):
    """
    Genera una clave Fernet y la almacena en key_path con permisos 0o600.
    Retorna la clave en bytes (urlsafe_base64-encoded, lista para Fernet).
    """
    from cryptography.fernet import Fernet
    key = Fernet.generate_key()  # ya viene en urlsafe_base64
    # Escribe el fichero de clave
    try:
        with open(key_path, "wb") as f:
            f.write(key)
        # establecer permisos 600 en unix; en windows no falla pero no hace nada
        try:
            key_path.chmod(0o600)
        except Exception:
            pass
        print(f"[+] Clave guardada en: {str(key_path)} (permisos restringidos si el SO lo soporta)")
    except Exception as e:
        print("[!] Error guardando clave:", e)
        raise
    return key

def load_key_if_exists(key_path: Path):
    if key_path.exists():
        try:
            with open(key_path, "rb") as f:
                key = f.read()
            if key:
                print(f"[+] Clave existente encontrada en {str(key_path)} — se usará para cifrar.")
                return key
        except Exception as e:
            print("[!] Error leyendo clave existente:", e)
    return None

def create_archive(home: Path, tmp_archive_path: Path, platform_name: str):
    """
    Crea un archivo comprimido con TODO el contenido del directorio 'home' (solo).
    En Linux/macOS crea tar.gz; en Windows crea ZIP.
    """
    print(f"[*] Creando archivo temporal de respaldo en {tmp_archive_path} ...")
    if platform_name == "Windows":
        # Crear zip
        with zipfile.ZipFile(tmp_archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # Recorremos el home y añadimos archivos con rutas relativas
            for root, dirs, files in os.walk(home):
                rel_root = os.path.relpath(root, home)
                # Añadir carpeta (para preservar estructura vacía)
                if rel_root != ".":
                    zf.write(root, arcname=rel_root)
                for f in files:
                    abs_path = os.path.join(root, f)
                    arcname = os.path.join(rel_root, f) if rel_root != "." else f
                    try:
                        zf.write(abs_path, arcname=arcname)
                    except Exception as e:
                        print(f"[!] No se pudo añadir {abs_path}: {e}")
    else:
        # Unix-like: crear tar.gz
        with tarfile.open(tmp_archive_path, "w:gz") as tar:
            # Añadir contenido del home con arcname="." para que sea raíz del tar
            for item in sorted(home.iterdir()):
                try:
                    tar.add(item, arcname=item.name, recursive=True)
                except Exception as e:
                    print(f"[!] No se pudo añadir {item}: {e}")
    print("[+] Archivo de respaldo comprimido creado.")
    return tmp_archive_path

def encrypt_file(input_path: Path, output_path: Path, key: bytes):
    """
    Cifra input_path y escribe en output_path usando Fernet.
    Trabajo por bloques para no saturar memoria.
    """
    from cryptography.fernet import Fernet
    f = Fernet(key)
    BUFSIZE = 1024 * 64  # 64KB
    print(f"[*] Cifrando archivo y guardando como {str(output_path)} ...")
    # Leer todo el archivo en memoria no es ideal para archivos muy grandes.
    # Fernet cifra datos completos en una sola operación, así que hay que leer todo.
    # Para evitar usar demasiada RAM si el archivo es enorme, podemos:
    # - usar streaming con chacha20poly1305 u otra librería; o
    # - si confiamos en la memoria, leerlo todo.
    # Aquí leeremos por trozos y acumularemos en un bytearray (versión práctica).
    try:
        # Si archivo muy grande, podemos comprimirlo y luego cifrar en bloques pero Fernet
        # requiere cifrar todo a la vez porque produce un único token con auth tag.
        # Implementación práctica: si archivo > 1.5GB abortar para evitar OOM.
        max_safe = 1_500_000_000  # ~1.5GB
        size = input_path.stat().st_size
        if size > max_safe:
            print("[!] Archivo de respaldo demasiado grande (>", max_safe, " bytes). Abortando para evitar OOM.")
            raise MemoryError("Archivo de respaldo demasiado grande para cifrado con Fernet en este script.")
        with open(input_path, "rb") as fin:
            data = fin.read()
        token = f.encrypt(data)
        with open(output_path, "wb") as fout:
            fout.write(token)
        print("[+] Archivo cifrado creado correctamente.")
    except Exception as e:
        print("[!] Error durante cifrado:", e)
        raise

# ---- Main flow ----
def main():
    print("=== RespaldoCifrado v1.0 ===")
    # Determinar home del usuario
    home = Path.home()
    print(f"[*] Directorio del usuario detectado: {home}")

    # Comprobar que no estamos intentando respaldar la raíz o sistema
    # (solo respaldamos contenido dentro del home)
    if not home.exists() or not home.is_dir():
        print("[!] No se pudo determinar el directorio del usuario. Abortando.")
        sys.exit(1)

    platform_name = "Windows" if os.name == "nt" else "Unix"
    print(f"[*] Plataforma detectada: {platform_name}")

    # Asegurarnos de que cryptography está disponible (o instalarla)
    ok = ensure_cryptography()
    if not ok:
        print("[!] 'cryptography' es necesaria para cifrar. Instálala manualmente e intenta de nuevo.")
        sys.exit(1)
    # ahora importamos Fernet
    try:
        from cryptography.fernet import Fernet  # noqa: F401
    except Exception as e:
        print("[!] Error importando cryptography:", e)
        sys.exit(1)

    # Preparar paths
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"respaldo-{timestamp}"
    # Archivo final cifrado en la carpeta home
    final_enc = home / f"{backup_name}.enc"
    # Ruta para la clave
    key_path = home / ".respaldo_key"

    # Si existe clave, la usamos; sino, la generamos
    key = load_key_if_exists(key_path)
    if key is None:
        key = generate_and_store_key(key_path)

    # Crear archivo temporal de respaldo
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        if platform_name == "Windows":
            tmp_archive = tmpdir_path / f"{backup_name}.zip"
        else:
            tmp_archive = tmpdir_path / f"{backup_name}.tar.gz"

        create_archive(home, tmp_archive, "Windows" if platform_name == "Windows" else "Unix")

        # Cifrar archivo temporal -> final_enc
        try:
            encrypt_file(tmp_archive, final_enc, key)
        except MemoryError as me:
            print("[!] Operación abortada por límite de tamaño:", me)
            sys.exit(1)
        except Exception as e:
            print("[!] Error cifrando respaldo:", e)
            sys.exit(1)

    # Mostrar info final
    print(f"[+] Respaldo cifrado creado en: {str(final_enc)}")
    print(f"[i] Archivo de clave: {str(key_path)}")
    print("[i] IMPORTANTE: haz copia de seguridad del archivo de clave en un lugar seguro. Sin esa clave NO podrás descifrar el respaldo.")
    print("[i] El script no ha modificado archivos originales.")
    print("=== Proceso finalizado ===")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Abortado por el usuario.")
        sys.exit(1)
