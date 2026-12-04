#!/usr/bin/env bash
# Генерація локального PKI для практичної роботи №3 (mTLS + SMTP).
# POSIX-версія generate_certs.ps1: той самий набір сертифікатів,
# але без PowerShell. Запуск: bash generate_certs.sh
#
# Потрібен openssl 3.x. На Windows зручно запускати з Git Bash:
#   "C:\Program Files\Git\bin\bash.exe" generate_certs.sh

set -euo pipefail

# У Git Bash (MSYS) шлях у -subj "/CN=..." перетворюється на Windows-шлях.
# Вимикаємо це перетворення, інакше openssl отримує "C:/Program Files/Git/CN=...".
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' ;;
esac

DIR="${1:-certs}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="$ROOT/$DIR"

if command -v openssl >/dev/null 2>&1; then
    OPENSSL="$(command -v openssl)"
else
    echo "openssl не знайдено. Встановіть OpenSSL або додайте його в PATH." >&2
    exit 1
fi

mkdir -p "$CERT_DIR/rogue"
cd "$CERT_DIR"

echo "=== Генерація локального PKI (mTLS) ==="
echo "[*] OpenSSL: $OPENSSL"
echo "[*] Директорія: $CERT_DIR"

echo "[1/4] Кореневий сертифікат MyRootCA..."
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout ca.key -out ca.crt -days 3650 \
    -subj "/CN=MyRootCA/O=Secure Alert Lab" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "[2/4] Серверний сертифікат localhost (SAN: localhost, 127.0.0.1)..."
"$OPENSSL" req -newkey rsa:2048 -nodes \
    -keyout server.key -out server.csr \
    -subj "/CN=localhost/O=Secure Alert Gateway"
cat > server.ext <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
basicConstraints=critical,CA:FALSE
EOF
"$OPENSSL" x509 -req -in server.csr \
    -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 365 -extfile server.ext

echo "[3/4] Клієнтський сертифікат CN=dispatcher-agent-01..."
"$OPENSSL" req -newkey rsa:2048 -nodes \
    -keyout client.key -out client.csr \
    -subj "/CN=dispatcher-agent-01/O=Secure Alert Gateway"
cat > client.ext <<'EOF'
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature
basicConstraints=critical,CA:FALSE
EOF
"$OPENSSL" x509 -req -in client.csr \
    -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days 365 -extfile client.ext

echo "[4/4] Сторонній CA та rogue-клієнт для перевірки відмови..."
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout rogue/rogue-ca.key -out rogue/rogue-ca.crt -days 365 \
    -subj "/CN=RogueRootCA/O=Untrusted Lab" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
"$OPENSSL" req -newkey rsa:2048 -nodes \
    -keyout rogue/rogue-client.key -out rogue/rogue-client.csr \
    -subj "/CN=rogue-agent/O=Untrusted Lab"
cat > rogue/rogue-client.ext <<'EOF'
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature
basicConstraints=critical,CA:FALSE
EOF
"$OPENSSL" x509 -req -in rogue/rogue-client.csr \
    -CA rogue/rogue-ca.crt -CAkey rogue/rogue-ca.key -CAcreateserial \
    -out rogue/rogue-client.crt -days 365 -extfile rogue/rogue-client.ext

rm -f ./*.csr ./*.ext ./ca.srl ./rogue/*.csr ./rogue/*.ext ./rogue/*.srl

echo
echo "[+] PKI готовий:"
find . -type f -printf '    %-32p %7s B\n' | sort
echo
echo "Перевірка сертифіката клієнта:"
echo "    go run ./cmd/certinfo -file $DIR/client.crt"
