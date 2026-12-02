#!/bin/sh
# Compila el chat y genera chat-cifrado.jar (requiere JDK 17 o superior).
set -e
cd "$(dirname "$0")"
rm -rf out
javac -encoding UTF-8 -d out src/chat/*.java
jar --create --file chat-cifrado.jar --main-class chat.Principal -C out .
echo "Listo: chat-cifrado.jar"
