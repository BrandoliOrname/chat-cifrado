@echo off
rem Compila el chat y genera chat-cifrado.jar (requiere JDK 17 o superior).
cd /d "%~dp0"
if exist out rmdir /s /q out
javac -encoding UTF-8 -d out src\chat\*.java || exit /b 1
jar --create --file chat-cifrado.jar --main-class chat.Principal -C out . || exit /b 1
echo Listo: chat-cifrado.jar
