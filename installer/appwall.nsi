; Setup program for appwall.
;
; Build (after `cargo build --release`):
;   makensis /DVERSION=0.1.0 /DBINDIR=..\target\release installer\appwall.nsi
;
; The setup copies appwall.exe and appwall-gui.exe into
; C:\Program Files\appwall (only administrators can write there) and then
; runs `appwall.exe install` from that folder, so the installed program sets
; up its own rules, logger service and Start menu shortcut exactly as the
; command line install does.
;
; - First install: asks whether to turn blocking on now.
; - Upgrade (an allowlist already exists): keeps the allowlist and leaves
;   blocking on or off as it was.
; - Silent install (/S): blocking stays off on a first install.

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !error "Pass the version, e.g. /DVERSION=0.1.0"
!endif
!ifndef BINDIR
  !define BINDIR "..\target\release"
!endif
!ifndef OUTFILE
  !define OUTFILE "appwall-setup-${VERSION}.exe"
!endif

!define APPNAME "appwall"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\appwall"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
; appwall.exe finds its folder through Windows' Known Folders API, so the
; folder is fixed and there is no folder page.
InstallDir "$PROGRAMFILES64\appwall"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
BrandingText "${APPNAME} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "FileDescription" "${APPNAME} setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"

!define MUI_ICON "..\assets\appwall.ico"
!define MUI_UNICON "..\assets\appwall.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Set up ${APPNAME} ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "appwall blocks every program on this PC from the internet, in both directions, unless you have allowed it, and logs each blocked attempt.$\r$\n$\r$\nIt installs to C:\Program Files\appwall. If appwall is already installed, your allowed programs and logs are kept, and blocking stays on or off as it is now.$\r$\n$\r$\nClick Next to continue."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "appwall is installed"
!define MUI_FINISHPAGE_TEXT "Open appwall from the Start menu to see blocked programs, allow the ones you trust, and turn blocking on or off.$\r$\n$\r$\nRestart a program after allowing it."
!define MUI_FINISHPAGE_RUN "$INSTDIR\appwall-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open appwall now"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "appwall needs 64-bit Windows 10 or 11." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; Stops the logger service and closes the window so their files can be
; replaced. Neither changes the blocking rules: Windows keeps enforcing them.
!macro StopRunning
  DetailPrint "Closing the appwall window and stopping its logger service..."
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /f /im appwall-gui.exe'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\net.exe" stop appwall'
  Pop $0
  ; Give the processes a moment to exit and release their files.
  Sleep 1500
!macroend

Section "appwall" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"

  ; An existing allowlist means this is an upgrade.
  StrCpy $1 "upgrade"
  ${IfNot} ${FileExists} "$INSTDIR\allowlist.txt"
    StrCpy $1 "fresh"
  ${EndIf}

  !insertmacro StopRunning

  SetOverwrite on
  File "${BINDIR}\appwall.exe"
  File "${BINDIR}\appwall-gui.exe"

  ${If} $1 == "upgrade"
    StrCpy $2 "--no-enable"
  ${Else}
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
      "Turn blocking on now?$\r$\n$\r$\nYes: every program except core Windows networking loses internet access straight away, including your web browser, until you allow it in the appwall window.$\r$\n$\r$\nNo: appwall is installed with blocking off. Allow your programs first, then click Turn blocking on in the appwall window." \
      /SD IDNO IDYES enable_now
    StrCpy $2 "--no-enable"
    Goto run_install
    enable_now:
    StrCpy $2 ""
  ${EndIf}

  run_install:
  DetailPrint "Running: appwall install --yes $2"
  nsExec::ExecToLog '"$INSTDIR\appwall.exe" install --yes $2'
  Pop $0
  ${If} $0 != "0"
    MessageBox MB_OK|MB_ICONSTOP "appwall install failed (exit code $0). Click Show details to see why." /SD IDOK
    Abort "appwall install failed"
  ${EndIf}

  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher" "${APPNAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\appwall-gui.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/M=*.exe /S=0K /G=0" $3 $4 $5
  WriteRegDWORD HKLM "${UNINSTKEY}" "EstimatedSize" $3
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /f /im appwall-gui.exe'
  Pop $0

  ${If} ${FileExists} "$INSTDIR\appwall.exe"
    DetailPrint "Running: appwall uninstall"
    nsExec::ExecToLog '"$INSTDIR\appwall.exe" uninstall'
    Pop $0
    ${If} $0 != "0"
      MessageBox MB_OK|MB_ICONSTOP "appwall uninstall failed (exit code $0), so nothing was deleted. Click Show details to see why." /SD IDOK
      Abort "appwall uninstall failed"
    ${EndIf}
  ${EndIf}
  Sleep 1000

  Delete /REBOOTOK "$INSTDIR\appwall.exe"
  Delete /REBOOTOK "$INSTDIR\appwall-gui.exe"
  Delete "$INSTDIR\uninstall.exe"

  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
    "Also delete your list of allowed programs and the blocked-activity logs?$\r$\n$\r$\nChoose No to keep them in $INSTDIR for a later reinstall." \
    /SD IDNO IDNO keep_data
  Delete "$INSTDIR\allowlist.txt"
  Delete "$INSTDIR\allowlist.txt.tmp"
  RMDir /r "$INSTDIR\logs"
  keep_data:
  ; Removes the folder only if nothing is left in it.
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINSTKEY}"
SectionEnd
