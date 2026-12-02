@echo off
rem Compila y ejecuta las pruebas automaticas.
cd /d "%~dp0"
if exist out-test rmdir /s /q out-test
javac -encoding UTF-8 -d out-test src\chat\*.java test\chat\*.java || exit /b 1
java -cp out-test chat.PruebasCripto
