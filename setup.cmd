@echo off
cd /d C:\Users\WDAGUtilityAccount\Desktop\project
if not exist python-installer.exe (
  echo python-installer.exe is missing from the project folder
  pause
  exit /b 1
)
start /wait python-installer.exe /quiet InstallAllUsers=1 PrependPath=1 TargetDir=C:\Python313
C:\Python313\python.exe -m pip install cryptography
set PATH=C:\Python313;C:\Python313\Scripts;%PATH%
echo.
echo Ready. Python is on PATH in this window.
cmd /k