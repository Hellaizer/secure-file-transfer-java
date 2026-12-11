@echo off
setlocal
cd /d "%~dp0"
if not exist build\classes mkdir build\classes
if not exist dist mkdir dist
(for %%i in (src\sft\*.java) do @echo %%i) > build\sources.txt
javac --release 16 -encoding UTF-8 -d build\classes @build\sources.txt
if errorlevel 1 exit /b 1
jar --create --file dist\Client.jar --main-class sft.Client -C build\classes .
if errorlevel 1 exit /b 1
jar --create --file dist\Server.jar --main-class sft.Server -C build\classes .
