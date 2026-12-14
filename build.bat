@echo off
if not exist out mkdir out
javac -encoding UTF-8 --release 17 -d out src\OsirisLauncher.java || exit /b 1
jar --create --file OsirisCheatCheck.jar --main-class OsirisLauncher -C out .
