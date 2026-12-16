; Shared NSIS helpers for WGX Windows Client & Server installers
; Pure Win32 / NSIS implementation (no PowerShell dependency)

!ifndef WGX_COMMON_NSH
!define WGX_COMMON_NSH

!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"

; Service state constants from Win32 winsvc.h
!define SVC_STATE_MISSING       0
!define SVC_STATE_STOPPED       1
!define SVC_STATE_START_PENDING 2
!define SVC_STATE_STOP_PENDING  3
!define SVC_STATE_RUNNING       4

; ---------------------------------------------------------------------------
; ResolveProgramData: returns %ProgramData% (or $APPDATA fallback in all-users ctx)
; Usage:
;   Call ResolveProgramData
;   Pop $DATADIR
; ---------------------------------------------------------------------------
!macro DEFINE_RESOLVE_PROGRAM_DATA un
Function ${un}ResolveProgramData
  Push $0
  ReadEnvStr $0 "ProgramData"
  ${If} $0 == ""
    StrCpy $0 "$APPDATA"
  ${EndIf}
  Exch $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; QueryServiceState: locale-independent Win32 SCM query via advapi32.dll
; Input (stack): service name
; Output (stack): 0=not found, 1=STOPPED, 2=START_PENDING, 3=STOP_PENDING, 4=RUNNING
; ---------------------------------------------------------------------------
!macro DEFINE_QUERY_SERVICE_STATE un
Function ${un}QueryServiceState
  Exch $0 ; $0 = service name
  Push $1 ; hSCM
  Push $2 ; hSvc
  Push $3 ; lpServiceStatus
  Push $4 ; QueryServiceStatus ret
  Push $5 ; dwCurrentState

  StrCpy $5 ${SVC_STATE_MISSING}

  ; OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT=0x0001)
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i 1) p .r1'
  ${If} $1 != 0
    ; OpenServiceW(hSCM, name, SERVICE_QUERY_STATUS=0x0004)
    System::Call 'advapi32::OpenServiceW(p r1, w r0, i 4) p .r2'
    ${If} $2 != 0
      ; SERVICE_STATUS struct = 7 DWORDs (28 bytes)
      System::Call '*(i 0, i 0, i 0, i 0, i 0, i 0, i 0) p .r3'
      ${If} $3 != 0
        System::Call 'advapi32::QueryServiceStatus(p r2, p r3) i .r4'
        ${If} $4 != 0
          System::Call '*$3(i, i .r5)'
        ${EndIf}
        System::Free $3
      ${EndIf}
      System::Call 'advapi32::CloseServiceHandle(p r2)'
    ${EndIf}
    System::Call 'advapi32::CloseServiceHandle(p r1)'
  ${EndIf}

  StrCpy $0 $5
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; KillProcessByName: forcefully stops matching image name if running (hidden)
; ---------------------------------------------------------------------------
!macro DEFINE_KILL_PROCESS un
Function ${un}KillProcessByName
  Exch $0 ; image name e.g. wgx-tray.exe
  Push $1
  ${DisableX64FSRedirection}
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /T /IM "$0"'
  Pop $1
  ${EnableX64FSRedirection}
  Pop $1
  Pop $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; StopServiceWait: stops Windows service and waits up to 15s for STOPPED
; Input (stack): service name
; ---------------------------------------------------------------------------
!macro DEFINE_STOP_SERVICE_WAIT un
Function ${un}StopServiceWait
  Exch $0 ; service name
  Push $1 ; state
  Push $2 ; retry counter
  Push $3 ; exec rc

  Push $0
  Call ${un}QueryServiceState
  Pop $1

  ${If} $1 != ${SVC_STATE_MISSING}
  ${AndIf} $1 != ${SVC_STATE_STOPPED}
    DetailPrint "Stopping service $0..."
    ${DisableX64FSRedirection}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop "$0"'
    Pop $3
    ${EnableX64FSRedirection}

    StrCpy $2 0
    ${DoWhile} $2 < 30
      Sleep 500
      Push $0
      Call ${un}QueryServiceState
      Pop $1
      ${If} $1 == ${SVC_STATE_STOPPED}
      ${OrIf} $1 == ${SVC_STATE_MISSING}
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
    ${Loop}
  ${EndIf}

  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; DeleteServiceWait: deletes Windows service and waits up to 15s for removal
; Input (stack): service name
; ---------------------------------------------------------------------------
!macro DEFINE_DELETE_SERVICE_WAIT un
Function ${un}DeleteServiceWait
  Exch $0 ; service name
  Push $1 ; state
  Push $2 ; retry counter
  Push $3 ; exec rc

  Push $0
  Call ${un}QueryServiceState
  Pop $1

  ${If} $1 != ${SVC_STATE_MISSING}
    DetailPrint "Removing existing service $0..."
    ${DisableX64FSRedirection}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete "$0"'
    Pop $3
    ${EnableX64FSRedirection}

    StrCpy $2 0
    ${DoWhile} $2 < 30
      Sleep 500
      Push $0
      Call ${un}QueryServiceState
      Pop $1
      ${If} $1 == ${SVC_STATE_MISSING}
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
    ${Loop}
  ${EndIf}

  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; StartServiceWait: sets auto start, starts service, waits up to 15s for RUNNING
; Input (stack): service name
; Output (stack): 1 if running, 0 if failed/timed out
; ---------------------------------------------------------------------------
!macro DEFINE_START_SERVICE_WAIT
Function StartServiceWait
  Exch $0 ; service name
  Push $1 ; state
  Push $2 ; retry counter
  Push $3 ; exec rc

  DetailPrint "Starting service $0..."
  ${DisableX64FSRedirection}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" config "$0" start= auto'
  Pop $3
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start "$0"'
  Pop $3
  ${EnableX64FSRedirection}

  StrCpy $2 0
  ${DoWhile} $2 < 30
    Push $0
    Call QueryServiceState
    Pop $1
    ${If} $1 == ${SVC_STATE_RUNNING}
      ${ExitDo}
    ${EndIf}
    Sleep 500
    IntOp $2 $2 + 1
  ${Loop}

  ${If} $1 == ${SVC_STATE_RUNNING}
    StrCpy $0 1
  ${Else}
    StrCpy $0 0
  ${EndIf}

  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd
!macroend

; ---------------------------------------------------------------------------
; CheckSingleInstance: prevent concurrent installer runs
; ---------------------------------------------------------------------------
!macro CHECK_SINGLE_INSTANCE MUTEX_NAME
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "${MUTEX_NAME}") p .r1 ?e'
  Pop $0
  ${If} $0 == 183 ; ERROR_ALREADY_EXISTS
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(MSG_ALREADY_RUNNING)"
    Abort
  ${EndIf}
!macroend

; ---------------------------------------------------------------------------
; RequireWin64AndAdmin: enforce 64-bit Windows + Administrator privileges
; ---------------------------------------------------------------------------
!macro REQUIRE_WIN64_AND_ADMIN
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "$(MSG_X64_REQUIRED)"
    Abort
  ${EndIf}

  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    MessageBox MB_OK|MB_ICONSTOP "$(MSG_ADMIN_REQUIRED)"
    Abort
  ${EndIf}

  SetRegView 64
  SetShellVarContext all
!macroend

!endif ; WGX_COMMON_NSH
