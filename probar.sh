#!/bin/sh
# Compila y ejecuta las pruebas automaticas.
set -e
cd "$(dirname "$0")"
rm -rf out-test
javac -encoding UTF-8 -d out-test src/chat/*.java test/chat/*.java
java -cp out-test chat.PruebasCripto
