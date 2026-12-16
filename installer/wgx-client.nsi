; WGX Windows Client Installer (NSIS 3.x Unicode, 64-bit)
; Pure Win32 installation — zero PowerShell / ExecutionPolicy / encoding issues.

Unicode True
ManifestDPIAware true
ManifestSupportedOS all

!ifndef APP_VERSION
  !define APP_VERSION "1.0.0"
!endif
!ifndef DIST_DIR
  !define DIST_DIR "../dist/staging"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "../dist/WGX-Client-Setup-v${APP_VERSION}-amd64.exe"
!endif

!define APP_NAME        "WGX Client"
!define APP_DISPLAY     "WGX 客户端"
!define APP_PUBLISHER   "WGX Contributors"
!define APP_URL         "https://github.com/wzc20090621-gif/wgx"
!define SERVICE_NAME    "WgxClient"
!define REG_UNINSTALL   "Software\Microsoft\Windows\CurrentVersion\Uninstall\WGX-Client"
!define REG_RUN         "Software\Microsoft\Windows\CurrentVersion\Run"
!define REG_RUN_VALUE   "WgxClientTray"
!define SM_FOLDER       "WGX 客户端"

Name "${APP_DISPLAY} ${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\WGX-Client"
InstallDirRegKey HKLM "${REG_UNINSTALL}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "WGX Windows Client"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "WGX WireGuardNT Windows Client Setup"
VIAddVersionKey "FileVersion" "${APP_VERSION}.0"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License - Copyright (c) 2026 WGX Contributors"

!include "MUI2.nsh"
!include "Sections.nsh"
!include "common.nsh"

; ---------------------------------------------------------------------------
; MUI2 Configuration
; ---------------------------------------------------------------------------
!define MUI_ABORTWARNING
!define MUI_ICON "${DIST_DIR}/wgx.ico"
!define MUI_UNICON "${DIST_DIR}/wgx.ico"

!define MUI_WELCOMEPAGE_TITLE "$(MSG_WELCOME_TITLE)"
!define MUI_WELCOMEPAGE_TEXT "$(MSG_WELCOME_TEXT)"

!define MUI_FINISHPAGE_TITLE "$(MSG_FINISH_TITLE)"
!define MUI_FINISHPAGE_TEXT "$(MSG_FINISH_TEXT)"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "$(MSG_FINISH_RUN_TRAY)"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchTrayDeElevated

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "../LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

; ---------------------------------------------------------------------------
; Localized Strings (SimpChinese + English)
; ---------------------------------------------------------------------------
LangString MSG_ALREADY_RUNNING ${LANG_SIMPCHINESE} "WGX 客户端安装程序已在运行中。"
LangString MSG_ALREADY_RUNNING ${LANG_ENGLISH}     "WGX Client Setup is already running."

LangString MSG_X64_REQUIRED ${LANG_SIMPCHINESE} "WGX 仅支持 64 位 Windows (amd64 / x64) 系统。"
LangString MSG_X64_REQUIRED ${LANG_ENGLISH}     "WGX requires 64-bit Windows (amd64 / x64)."

LangString MSG_ADMIN_REQUIRED ${LANG_SIMPCHINESE} "安装/卸载 WGX 服务需要管理员权限，请右键以管理员身份运行。"
LangString MSG_ADMIN_REQUIRED ${LANG_ENGLISH}     "Administrator privileges are required to install or uninstall WGX Client."

LangString MSG_WELCOME_TITLE ${LANG_SIMPCHINESE} "欢迎安装 WGX 客户端 ${APP_VERSION}"
LangString MSG_WELCOME_TITLE ${LANG_ENGLISH}     "Welcome to WGX Client ${APP_VERSION} Setup"

LangString MSG_WELCOME_TEXT ${LANG_SIMPCHINESE} "本向导将在您的电脑上安装 WGX WireGuardNT 客户端服务与纯 GUI 四色系统托盘。$\r$\n$\r$\n• 无需提前安装官方 WireGuard，内置签名驱动$\r$\n• WgxClient 后台服务开机仅待机，不修改系统路由$\r$\n• 日常连接/断开与分流切换无需 UAC 管理员弹窗$\r$\n• 支持覆盖升级并完整保留现有配置$\r$\n$\r$\n点击「下一步」继续。"
LangString MSG_WELCOME_TEXT ${LANG_ENGLISH}     "This wizard will install WGX WireGuardNT Client Service and the pure-GUI system tray companion.$\r$\n$\r$\n• Built-in signed WireGuardNT driver (no official WireGuard required)$\r$\n• WgxClient service boots in standby mode without altering routes$\r$\n• Everyday connect/disconnect requires no UAC prompts$\r$\n• Upgrades cleanly while preserving existing configuration$\r$\n$\r$\nClick Next to continue."

LangString MSG_FINISH_TITLE ${LANG_SIMPCHINESE} "WGX 客户端安装完成"
LangString MSG_FINISH_TITLE ${LANG_ENGLISH}     "WGX Client Setup Complete"

LangString MSG_FINISH_TEXT ${LANG_SIMPCHINESE} "WGX 客户端后台服务 (WgxClient) 已成功安装并处于待机状态（未连接 VPN，未改动网络路由）。$\r$\n$\r$\n使用方式：$\r$\n• 左键单击右下角托盘盾牌图标打开 Web 控制台 (127.0.0.1:19091)$\r$\n• 在控制台粘贴服务端导出的 wgx://v1/... 配对码保存后即可一键连接$\r$\n• 右键托盘图标可快速连接/断开或切换分流模式"
LangString MSG_FINISH_TEXT ${LANG_ENGLISH}     "WGX Client background service (WgxClient) is installed and running in standby mode (VPN disconnected, routes untouched).$\r$\n$\r$\nHow to use:$\r$\n• Left-click the tray shield icon to open the Web Console (127.0.0.1:19091)$\r$\n• Paste your wgx://v1/... pairing string and click Connect$\r$\n• Right-click the tray icon for quick connect/disconnect and route mode switching"

LangString MSG_FINISH_RUN_TRAY ${LANG_SIMPCHINESE} "立即启动 WGX 系统托盘图标"
LangString MSG_FINISH_RUN_TRAY ${LANG_ENGLISH}     "Launch WGX System Tray now"

LangString SEC_CORE_NAME ${LANG_SIMPCHINESE} "核心程序与 WgxClient 后台服务（必选）"
LangString SEC_CORE_NAME ${LANG_ENGLISH}     "Core Binaries & WgxClient Service (Required)"

LangString SEC_AUTOSTART_NAME ${LANG_SIMPCHINESE} "开机自动启动系统托盘（推荐）"
LangString SEC_AUTOSTART_NAME ${LANG_ENGLISH}     "Start System Tray at Windows Sign-in (Recommended)"

LangString SEC_DESKTOP_NAME ${LANG_SIMPCHINESE} "创建桌面快捷方式"
LangString SEC_DESKTOP_NAME ${LANG_ENGLISH}     "Create Desktop Shortcut"

LangString DESC_CORE ${LANG_SIMPCHINESE} "安装 wgx-client.exe、wgx-tray.exe、内置 WireGuardNT 驱动，并注册开机待机运行的 WgxClient 系统服务。"
LangString DESC_CORE ${LANG_ENGLISH}     "Installs wgx-client.exe, wgx-tray.exe, WireGuardNT driver, and registers the WgxClient Windows service."

LangString DESC_AUTOSTART ${LANG_SIMPCHINESE} "通过系统登录自启项在用户登录时自动启动纯 GUI 托盘图标（所有用户生效，无黑框）。"
LangString DESC_AUTOSTART ${LANG_ENGLISH}     "Registers wgx-tray.exe in HKLM Run so the pure-GUI tray icon starts automatically for all users."

LangString DESC_DESKTOP ${LANG_SIMPCHINESE} "在公共桌面创建「WGX 客户端托盘」快捷方式。"
LangString DESC_DESKTOP ${LANG_ENGLISH}     "Creates a WGX Client Tray shortcut on the Desktop."

LangString MSG_SVC_INSTALL_FAIL ${LANG_SIMPCHINESE} "注册 WgxClient 系统服务失败。请检查是否被安全软件拦截或查看安装日志。"
LangString MSG_SVC_INSTALL_FAIL ${LANG_ENGLISH}     "Failed to register the WgxClient Windows service. Check antivirus logs or installation details."

LangString MSG_SVC_START_WARN ${LANG_SIMPCHINESE} "WgxClient 服务已安装，但未能在 15 秒内进入运行状态。您可以在「服务 (services.msc)」或事件查看器中检查原因。"
LangString MSG_SVC_START_WARN ${LANG_ENGLISH}     "WgxClient service was installed, but did not reach Running state within 15 seconds. Inspect Windows Event Viewer for details."

LangString MSG_UNINST_KEEP_DATA ${LANG_SIMPCHINESE} "是否同时删除客户端配置文件目录？$\r$\n$DATADIR$\r$\n$\r$\n点击「否」可保留已导入的配对码与分流规则，便于日后重装。"
LangString MSG_UNINST_KEEP_DATA ${LANG_ENGLISH}     "Also remove client configuration directory?$\r$\n$DATADIR$\r$\n$\r$\nClick No to keep your imported profile and split-tunnel rules for future reinstalls."

LangString SHORTCUT_TRAY ${LANG_SIMPCHINESE} "WGX 客户端托盘"
LangString SHORTCUT_TRAY ${LANG_ENGLISH}     "WGX Client Tray"

LangString SHORTCUT_STATUS ${LANG_SIMPCHINESE} "查看客户端状态与直连地址"
LangString SHORTCUT_STATUS ${LANG_ENGLISH}     "View WGX Client Status"

LangString SHORTCUT_UNINST ${LANG_SIMPCHINESE} "卸载 WGX 客户端"
LangString SHORTCUT_UNINST ${LANG_ENGLISH}     "Uninstall WGX Client"

; ---------------------------------------------------------------------------
; Variables & Shared Helper Instantiations
; ---------------------------------------------------------------------------
Var DATADIR
Var NOAUTOSTART_FLAG
Var PURGE_FLAG

!insertmacro DEFINE_RESOLVE_PROGRAM_DATA ""
!insertmacro DEFINE_QUERY_SERVICE_STATE ""
!insertmacro DEFINE_KILL_PROCESS ""
!insertmacro DEFINE_STOP_SERVICE_WAIT ""
!insertmacro DEFINE_DELETE_SERVICE_WAIT ""
!insertmacro DEFINE_START_SERVICE_WAIT

!insertmacro DEFINE_RESOLVE_PROGRAM_DATA "un."
!insertmacro DEFINE_QUERY_SERVICE_STATE "un."
!insertmacro DEFINE_KILL_PROCESS "un."
!insertmacro DEFINE_STOP_SERVICE_WAIT "un."
!insertmacro DEFINE_DELETE_SERVICE_WAIT "un."

; ---------------------------------------------------------------------------
; Installer Initialization
; ---------------------------------------------------------------------------
Function .onInit
  !insertmacro CHECK_SINGLE_INSTANCE "Global\WGXClientSetupMutex"
  !insertmacro REQUIRE_WIN64_AND_ADMIN

  Call ResolveProgramData
  Pop $0
  StrCpy $DATADIR "$0\wgx-client"

  ; Parse optional CLI flags for silent installs: /NOAUTOSTART
  StrCpy $NOAUTOSTART_FLAG "0"
  ${GetParameters} $0
  ${GetOptions} $0 "/NOAUTOSTART" $1
  ${IfNot} ${Errors}
    StrCpy $NOAUTOSTART_FLAG "1"
  ${EndIf}
FunctionEnd

Function .onSelChange
FunctionEnd

; ---------------------------------------------------------------------------
; Sections
; ---------------------------------------------------------------------------
Section "$(SEC_CORE_NAME)" SecCore
  SectionIn RO

  DetailPrint "Preparing installation directory: $INSTDIR"
  DetailPrint "Client data directory: $DATADIR"

  ; 1. Stop existing tray & service cleanly before overwriting binaries
  DetailPrint "Stopping running WGX client processes and service (if any)..."
  Push "wgx-tray.exe"
  Call KillProcessByName

  Push "${SERVICE_NAME}"
  Call StopServiceWait

  Push "wgx-client.exe"
  Call KillProcessByName
  Sleep 600

  ; Remove existing service registration so upgrades to a new InstallDir always update binPath
  ${If} ${FileExists} "$INSTDIR\wgx-client.exe"
    nsExec::ExecToLog '"$INSTDIR\wgx-client.exe" service uninstall'
    Pop $0
  ${EndIf}
  Push "${SERVICE_NAME}"
  Call DeleteServiceWait

  ; 2. Extract binaries & icon
  SetOutPath "$INSTDIR"
  CreateDirectory "$DATADIR"

  File "${DIST_DIR}/wgx-client.exe"
  File "${DIST_DIR}/wgx-tray.exe"
  File "${DIST_DIR}/wgx.ico"
  File "../LICENSE"

  ; 3. Register WgxClient service (also extracts verified wireguard.dll alongside exe)
  DetailPrint "Installing Windows service ${SERVICE_NAME}..."
  nsExec::ExecToLog '"$INSTDIR\wgx-client.exe" service install -data "$DATADIR"'
  Pop $0

  ${If} $0 != 0
    ; Fallback: if service remained in SCM (e.g. services.msc was open), reconfigure binPath
    Push "${SERVICE_NAME}"
    Call QueryServiceState
    Pop $1
    ${If} $1 != ${SVC_STATE_MISSING}
      DetailPrint "Service still present in SCM; reconfiguring binary path..."
      ${DisableX64FSRedirection}
      nsExec::ExecToLog '"$SYSDIR\sc.exe" config "${SERVICE_NAME}" binPath= "\"$INSTDIR\wgx-client.exe\" service run -data \"$DATADIR\"" start= auto'
      Pop $0
      ${EnableX64FSRedirection}
    ${EndIf}
  ${EndIf}

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "$(MSG_SVC_INSTALL_FAIL)"
    Abort
  ${EndIf}

  ; 4. Start WgxClient service (boots in standby mode; zero route changes)
  Push "${SERVICE_NAME}"
  Call StartServiceWait
  Pop $0
  ${If} $0 != 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(MSG_SVC_START_WARN)"
    ${EndIf}
  ${EndIf}

  ; 5. Clean up legacy Startup folder .lnk left by older PowerShell scripts
  ;    so the tray isn't double-launched at login (which triggers wmShowWebUI)
  SetShellVarContext current
  Delete "$SMSTARTUP\WGX 客户端托盘.lnk"
  Delete "$SMSTARTUP\WGX Client Tray.lnk"
  SetShellVarContext all
  Delete "$SMSTARTUP\WGX 客户端托盘.lnk"
  Delete "$SMSTARTUP\WGX Client Tray.lnk"

  ; 6. Create Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${SM_FOLDER}"
  CreateShortCut "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_TRAY).lnk" \
    "$INSTDIR\wgx-tray.exe" '-data "$DATADIR"' "$INSTDIR\wgx.ico" 0
  CreateShortCut "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_STATUS).lnk" \
    "$SYSDIR\cmd.exe" '/k ""$INSTDIR\wgx-client.exe" status -data "$DATADIR""' "$INSTDIR\wgx.ico" 0
  CreateShortCut "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_UNINST).lnk" \
    "$INSTDIR\uninstall.exe" "" "$INSTDIR\uninstall.exe" 0

  ; 7. Write uninstaller & Add/Remove Programs metadata (64-bit HKLM)
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${REG_UNINSTALL}" "DisplayName" "${APP_DISPLAY}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "DisplayIcon" "$INSTDIR\wgx.ico"
  WriteRegStr HKLM "${REG_UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REG_UNINSTALL}" "DataDir" "$DATADIR"
  WriteRegStr HKLM "${REG_UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${REG_UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "EstimatedSize" "$0"

  ; Print status to installation details log
  nsExec::ExecToLog '"$INSTDIR\wgx-client.exe" status -data "$DATADIR"'
  Pop $0
SectionEnd

Section "$(SEC_AUTOSTART_NAME)" SecAutoStart
  ${If} $NOAUTOSTART_FLAG == "1"
    DetailPrint "Skipping tray auto-start registration (/NOAUTOSTART)."
    DeleteRegValue HKLM "${REG_RUN}" "${REG_RUN_VALUE}"
  ${Else}
    DetailPrint "Registering WGX system tray auto-start for all users..."
    WriteRegStr HKLM "${REG_RUN}" "${REG_RUN_VALUE}" '"$INSTDIR\wgx-tray.exe" -data "$DATADIR"'
  ${EndIf}
SectionEnd

Section "$(SEC_DESKTOP_NAME)" SecDesktop
  CreateShortCut "$DESKTOP\$(SHORTCUT_TRAY).lnk" \
    "$INSTDIR\wgx-tray.exe" '-data "$DATADIR"' "$INSTDIR\wgx.ico" 0
SectionEnd

; If user unchecked SecAutoStart during an upgrade, remove any previous Run entry
Section -PostAutoStartCleanup
  ${IfNot} ${SectionIsSelected} ${SecAutoStart}
    DeleteRegValue HKLM "${REG_RUN}" "${REG_RUN_VALUE}"
  ${EndIf}
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "$(DESC_CORE)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutoStart} "$(DESC_AUTOSTART)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "$(DESC_DESKTOP)"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; Launch tray via explorer.exe on the Start Menu .lnk so it runs de-elevated
; in the logged-in desktop user's session (not stuck in elevated admin context).
Function LaunchTrayDeElevated
  ${If} ${FileExists} "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_TRAY).lnk"
    Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_TRAY).lnk"'
  ${Else}
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\wgx-tray.exe"'
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Uninstaller
; ---------------------------------------------------------------------------
Function un.onInit
  !insertmacro REQUIRE_WIN64_AND_ADMIN

  ReadRegStr $DATADIR HKLM "${REG_UNINSTALL}" "DataDir"
  ${If} $DATADIR == ""
    Call un.ResolveProgramData
    Pop $0
    StrCpy $DATADIR "$0\wgx-client"
  ${EndIf}

  StrCpy $PURGE_FLAG "0"
  ${GetParameters} $0
  ${GetOptions} $0 "/PURGE" $1
  ${IfNot} ${Errors}
    StrCpy $PURGE_FLAG "1"
  ${EndIf}
FunctionEnd

Section "Uninstall"
  DetailPrint "Stopping WGX client tray and service..."
  Push "wgx-tray.exe"
  Call un.KillProcessByName

  Push "${SERVICE_NAME}"
  Call un.StopServiceWait

  ${If} ${FileExists} "$INSTDIR\wgx-client.exe"
    nsExec::ExecToLog '"$INSTDIR\wgx-client.exe" service uninstall'
    Pop $0
  ${EndIf}
  Push "${SERVICE_NAME}"
  Call un.DeleteServiceWait

  Push "wgx-client.exe"
  Call un.KillProcessByName
  Sleep 600

  ; Remove auto-start and shortcuts
  DeleteRegValue HKLM "${REG_RUN}" "${REG_RUN_VALUE}"

  Delete "$DESKTOP\WGX 客户端托盘.lnk"
  Delete "$DESKTOP\WGX Client Tray.lnk"
  RMDir /r "$SMPROGRAMS\${SM_FOLDER}"

  SetShellVarContext current
  Delete "$SMSTARTUP\WGX 客户端托盘.lnk"
  Delete "$SMSTARTUP\WGX Client Tray.lnk"
  Delete "$DESKTOP\WGX 客户端托盘.lnk"
  SetShellVarContext all
  Delete "$SMSTARTUP\WGX 客户端托盘.lnk"
  Delete "$SMSTARTUP\WGX Client Tray.lnk"

  ; Remove installed program files
  Delete "$INSTDIR\wgx-client.exe"
  Delete "$INSTDIR\wgx-tray.exe"
  Delete "$INSTDIR\wgx.ico"
  Delete "$INSTDIR\wireguard.dll"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; Optionally remove configuration directory
  ${If} ${FileExists} "$DATADIR\*.*"
    ${If} $PURGE_FLAG == "1"
      DetailPrint "Purging client data directory: $DATADIR"
      RMDir /r "$DATADIR"
    ${ElseIfNot} ${Silent}
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(MSG_UNINST_KEEP_DATA)" IDYES`
        DetailPrint "Removing client data directory: $DATADIR"
        RMDir /r "$DATADIR"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  DeleteRegKey HKLM "${REG_UNINSTALL}"
SectionEnd
