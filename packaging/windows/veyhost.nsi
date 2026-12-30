; NSIS installer for Veyhost (per-user, no admin).
;
; Build (Windows, or Linux/macOS with makensis):
;   makensis -DVERSION=0.1.0 -DSOURCE_EXE=target\release\veyhost-app.exe ^
;     -DOUTFILE=dist\veyhost-0.1.0-windows-x86_64-setup.exe ^
;     packaging\windows\veyhost.nsi
;
; Installs to %LocalAppData%\Programs\Veyhost with a Start Menu
; shortcut and an uninstaller. The vault in %APPDATA%\Veyhost is
; never touched. Silent upgrade: run with /S (the update client
; deliberately runs it interactively instead).
; Code signing is not configured: sign with signtool in CI when a
; certificate exists (docs/packaging.md). Unsigned = SmartScreen.

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
; Numeric-only form for VIProductVersion (issue #66): a prerelease
; VERSION like 0.2.0-beta.1 must pass -DNUMERIC_VERSION=0.2.0.
!ifndef NUMERIC_VERSION
  !define NUMERIC_VERSION "${VERSION}"
!endif
!ifndef SOURCE_EXE
  !define SOURCE_EXE "..\..\target\release\veyhost-app.exe"
!endif
!ifndef OUTFILE
  !define OUTFILE "veyhost-${VERSION}-windows-x86_64-setup.exe"
!endif

Unicode True
Name "Veyhost"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\Veyhost"
InstallDirRegKey HKCU "Software\Veyhost" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
!ifdef ICON
  Icon "${ICON}"
  UninstallIcon "${ICON}"
!endif
VIProductVersion "${NUMERIC_VERSION}.0"
VIAddVersionKey "ProductName" "Veyhost"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "Veyhost"
VIAddVersionKey "LegalCopyright" "Copyright Veyhost contributors, Apache-2.0"
VIAddVersionKey "FileDescription" "SSH client with agentless server operations"

!include "MUI2.nsh"
!include "LogicLib.nsh"

; Close a running Veyhost gracefully (issue #68): taskkill without
; /F sends WM_CLOSE so the app can flush state; never force-kill
; a vault app. If it is still running after a grace period, ask
; the user (interactive) or abort (silent) instead of killing it.
Function CloseVeyhostGracefully
  ${Do}
    ExecWait 'taskkill /IM veyhost.exe' $0
    Sleep 1500
    ExecWait 'cmd /C tasklist /FI "IMAGENAME eq veyhost.exe" | find /I "veyhost.exe" >NUL' $0
    ${If} $0 != 0
      ${ExitDo}
    ${EndIf}
    ${If} ${Silent}
      DetailPrint "Veyhost is still running; aborting instead of force-killing it. Close Veyhost and retry."
      Abort "Veyhost is still running"
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Veyhost is still running. Close it, then click Retry to continue." IDRETRY +2
    Abort "Veyhost is still running"
  ${Loop}
FunctionEnd

; Uninstaller copy (NSIS functions are not shared between the
; installer and uninstaller).
Function un.CloseVeyhostGracefully
  ${Do}
    ExecWait 'taskkill /IM veyhost.exe' $0
    Sleep 1500
    ExecWait 'cmd /C tasklist /FI "IMAGENAME eq veyhost.exe" | find /I "veyhost.exe" >NUL' $0
    ${If} $0 != 0
      ${ExitDo}
    ${EndIf}
    ${If} ${Silent}
      DetailPrint "Veyhost is still running; aborting instead of force-killing it. Close Veyhost and retry."
      Abort "Veyhost is still running"
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Veyhost is still running. Close it, then click Retry to continue." IDRETRY +2
    Abort "Veyhost is still running"
  ${Loop}
FunctionEnd

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\veyhost.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Veyhost" SecMain
  SetOutPath "$INSTDIR"
  ; Close a running instance so the exe can be replaced on upgrade.
  ; (The update client quits before launching the installer; this
  ; covers manual upgrades.)
  Call CloseVeyhostGracefully
  File "/oname=veyhost.exe" "${SOURCE_EXE}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateDirectory "$SMPROGRAMS\Veyhost"
  CreateShortcut "$SMPROGRAMS\Veyhost\Veyhost.lnk" "$INSTDIR\veyhost.exe" "" "$INSTDIR\veyhost.exe" 0
  WriteRegStr HKCU "Software\Veyhost" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "DisplayName" "Veyhost"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "Publisher" "Veyhost"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "DisplayIcon" "$INSTDIR\veyhost.exe"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Call un.CloseVeyhostGracefully
  Delete "$INSTDIR\veyhost.exe"
  Delete "$INSTDIR\veyhost.exe.old"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Veyhost\Veyhost.lnk"
  RMDir "$SMPROGRAMS\Veyhost"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Veyhost"
  DeleteRegKey HKCU "Software\Veyhost"
  ; Deliberately kept: %APPDATA%\Veyhost (encrypted vault + settings).
SectionEnd
