@echo off
rem SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
rem SPDX-License-Identifier: MIT
rem
rem Build GidsCardTest.exe with the Visual Studio C++ compiler
setlocal

rem nothing to look for in a developer command prompt
where cl >nul 2>nul
if not errorlevel 1 goto build

rem vswhere is installed with every Visual Studio since 2017
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto novs
set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto novs
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul

:build
if not exist "%~dp0..\..\build" mkdir "%~dp0..\..\build"
cl /nologo /W4 /EHsc /DUNICODE /D_UNICODE /Fo"%TEMP%\\" /Fe"%~dp0..\..\build\GidsCardTest.exe" "%~dp0GidsCardTest.cpp"
exit /b %errorlevel%

:novs
echo Visual Studio with the C++ tools was not found.
echo Install it or run this script from a developer command prompt.
exit /b 1
