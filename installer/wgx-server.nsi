; WGX Windows Server Installer (NSIS 3.x Unicode, 64-bit)
; Pure Win32 installation — zero PowerShell script / ExecutionPolicy / encoding issues.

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
  !define OUT_FILE "../dist/WGX-Server-Setup-v${APP_VERSION}-amd64.exe"
!endif

!define APP_NAME        "WGX Server"
!define APP_DISPLAY     "WGX 服务端"
!define APP_PUBLISHER   "WGX Contributors"
!define APP_URL         "https://github.com/wzc20090621-gif/wgx"
!define SERVICE_NAME    "WgxServer"
!define REG_UNINSTALL   "Software\Microsoft\Windows\CurrentVersion\Uninstall\WGX-Server"
!define SM_FOLDER       "WGX 服务端"

Name "${APP_DISPLAY} ${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\WGX-Server"
InstallDirRegKey HKLM "${REG_UNINSTALL}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "WGX Windows Server"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "WGX WireGuardNT & HTTPS Rendezvous Server Setup"
VIAddVersionKey "FileVersion" "${APP_VERSION}.0"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License - Copyright (c) 2026 WGX Contributors"

!include "MUI2.nsh"
!include "nsDialogs.nsh"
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
!define MUI_FINISHPAGE_RUN_TEXT "$(MSG_FINISH_OPEN_CONSOLE)"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenServerConsoleAndToken

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "../LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
Page custom ServerConfigPageCreate ServerConfigPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

; ---------------------------------------------------------------------------
; Localized Strings (SimpChinese + English)
; ---------------------------------------------------------------------------
LangString MSG_ALREADY_RUNNING ${LANG_SIMPCHINESE} "WGX 服务端安装程序已在运行中。"
LangString MSG_ALREADY_RUNNING ${LANG_ENGLISH}     "WGX Server Setup is already running."

LangString MSG_X64_REQUIRED ${LANG_SIMPCHINESE} "WGX 服务端仅支持 64 位 Windows (amd64 / x64) 系统。"
LangString MSG_X64_REQUIRED ${LANG_ENGLISH}     "WGX Server requires 64-bit Windows (amd64 / x64)."

LangString MSG_ADMIN_REQUIRED ${LANG_SIMPCHINESE} "安装/卸载 WGX 服务端需要管理员权限，请右键以管理员身份运行。"
LangString MSG_ADMIN_REQUIRED ${LANG_ENGLISH}     "Administrator privileges are required to install or uninstall WGX Server."

LangString MSG_WELCOME_TITLE ${LANG_SIMPCHINESE} "欢迎安装 WGX 服务端 ${APP_VERSION}"
LangString MSG_WELCOME_TITLE ${LANG_ENGLISH}     "Welcome to WGX Server ${APP_VERSION} Setup"

LangString MSG_WELCOME_TEXT ${LANG_SIMPCHINESE} "本向导将在您的 Windows 服务器上安装单文件自包含 WGX 服务端。$\r$\n$\r$\n• 内置签名 WireGuardNT 驱动、HTTPS 会合点、L3 二跳级联引擎与本地 Web 管理台$\r$\n• 启动时自动配置 Windows 防火墙与 NetNat (10.254.0.0/24)$\r$\n• 支持单跳落地、二跳级联中转（客户端零改动）及旁路共存$\r$\n• 支持覆盖升级并完整保留设备密钥、二跳配置与 TLS 证书$\r$\n$\r$\n请确保云服务器安全组已放行 TCP 443 与 UDP 22000-22999。"
LangString MSG_WELCOME_TEXT ${LANG_ENGLISH}     "This wizard installs the self-contained WGX Server on Windows.$\r$\n$\r$\n• Embedded signed WireGuardNT driver, HTTPS rendezvous, L3 dual-hop chaining & local Web UI$\r$\n• Automatically maintains Windows Firewall rules and NetNat (10.254.0.0/24)$\r$\n• Supports direct exit mode, L3 chained two-hop relay (zero client changes) & side-by-side ports$\r$\n• Preserves existing peers, keys, upstream config, and TLS certificates on upgrade$\r$\n$\r$\nEnsure your cloud security group allows TCP 443 and UDP 22000-22999."

LangString MSG_CFG_TITLE ${LANG_SIMPCHINESE} "服务端初始网络参数"
LangString MSG_CFG_TITLE ${LANG_ENGLISH}     "Initial Server Network Settings"

LangString MSG_CFG_SUBTITLE ${LANG_SIMPCHINESE} "设置公网访问地址与 HTTPS 会合端口（安装后也可随时在 Web 管理台修改）"
LangString MSG_CFG_SUBTITLE ${LANG_ENGLISH}     "Configure Public Endpoint and HTTPS Rendezvous Port (can also be edited later in Web UI)"

LangString MSG_CFG_UPGRADE_NOTE ${LANG_SIMPCHINESE} "检测到已有服务端配置 ($DATADIR\state.json)。本次安装将升级程序文件并完整保留现有密钥、设备与端口设置。"
LangString MSG_CFG_UPGRADE_NOTE ${LANG_ENGLISH}     "Existing server state detected ($DATADIR\state.json). Upgrade will preserve all keys, peers, certificates, and port settings."

LangString MSG_CFG_ENDPOINT_LBL ${LANG_SIMPCHINESE} "公网 IP 或域名（Public Endpoint，可留空稍后在 Web 控制台填写）："
LangString MSG_CFG_ENDPOINT_LBL ${LANG_ENGLISH}     "Public IP or Domain (optional; can also be configured later in Web UI):"

LangString MSG_CFG_PORT_LBL ${LANG_SIMPCHINESE} "HTTPS 会合监听端口（全新部署建议 443；与旧 Caddy 旁路共存请填 8443）："
LangString MSG_CFG_PORT_LBL ${LANG_ENGLISH}     "HTTPS Rendezvous Port (443 recommended; use 8443 for side-by-side coexistence):"

LangString MSG_CFG_HINT ${LANG_SIMPCHINESE} "说明：WireGuard 默认 UDP 端口池为 22000–22999；Web 管理台仅监听本机回环 127.0.0.1:19090，不对外暴露。"
LangString MSG_CFG_HINT ${LANG_ENGLISH}     "Note: Default WireGuard UDP port pool is 22000-22999. Web UI binds strictly to loopback 127.0.0.1:19090."

LangString MSG_INVALID_ENDPOINT ${LANG_SIMPCHINESE} "公网 IP 或域名包含不支持的字符。仅允许字母、数字、点(.)、短横线(-)、下划线(_)与冒号(:)，且不能包含空格或协议前缀(https://)。"
LangString MSG_INVALID_ENDPOINT ${LANG_ENGLISH}     "Invalid Public Endpoint. Only letters, digits, '.', '-', '_', ':' are allowed (no spaces or https:// prefix)."

LangString MSG_INVALID_PORT ${LANG_SIMPCHINESE} "HTTPS 会合端口必须是 1 到 65535 之间的整数。"
LangString MSG_INVALID_PORT ${LANG_ENGLISH}     "HTTPS Rendezvous Port must be an integer between 1 and 65535."

LangString MSG_FINISH_TITLE ${LANG_SIMPCHINESE} "WGX 服务端安装完成"
LangString MSG_FINISH_TITLE ${LANG_ENGLISH}     "WGX Server Setup Complete"

LangString MSG_FINISH_TEXT ${LANG_SIMPCHINESE} "WgxServer 后台服务已安装并启动！$\r$\n$\r$\n下一步操作：$\r$\n1. 打开本地 Web 管理台：http://127.0.0.1:19090$\r$\n2. 使用终端窗口中显示的 Admin Token 登录（可随时从开始菜单查看）$\r$\n3. 在「2. 设备管理」新建设备并导出 wgx://v1/... 配对码或二维码$\r$\n4. （可选）如有域名，可在「3. 证书中心」启用 ACME 443 自动证书"
LangString MSG_FINISH_TEXT ${LANG_ENGLISH}     "WgxServer Windows service is installed and running!$\r$\n$\r$\nNext steps:$\r$\n1. Open the local Web Console: http://127.0.0.1:19090$\r$\n2. Sign in with the Admin Token displayed in the status window$\r$\n3. Create devices and export wgx://v1/... pairing strings or QR codes$\r$\n4. (Optional) Enable automatic ACME TLS on port 443 in Certificate Center"

LangString MSG_FINISH_OPEN_CONSOLE ${LANG_SIMPCHINESE} "打开服务端 Web 管理台并显示 Admin Token"
LangString MSG_FINISH_OPEN_CONSOLE ${LANG_ENGLISH}     "Open Web Console and display Admin Token"

LangString SEC_CORE_NAME ${LANG_SIMPCHINESE} "WGX 服务端核心程序与 WgxServer 系统服务（必选）"
LangString SEC_CORE_NAME ${LANG_ENGLISH}     "WGX Server Core & WgxServer Service (Required)"

LangString SEC_DESKTOP_NAME ${LANG_SIMPCHINESE} "创建桌面快捷方式（查看状态与打开管理台）"
LangString SEC_DESKTOP_NAME ${LANG_ENGLISH}     "Create Desktop Shortcut (Status & Web Console)"

LangString DESC_CORE ${LANG_SIMPCHINESE} "安装 wgx-server.exe 与内置 WireGuardNT 驱动，初始化配置并注册开机自启的 WgxServer 服务。"
LangString DESC_CORE ${LANG_ENGLISH}     "Installs wgx-server.exe with embedded WireGuardNT driver and registers the WgxServer Windows service."

LangString DESC_DESKTOP ${LANG_SIMPCHINESE} "在公共桌面创建快捷方式，方便一键打开本地管理台或查看 Admin Token。"
LangString DESC_DESKTOP ${LANG_ENGLISH}     "Creates a desktop shortcut to open the local Web UI or inspect Admin Token."

LangString MSG_SVC_INSTALL_FAIL ${LANG_SIMPCHINESE} "注册 WgxServer 系统服务失败。请检查是否被安全软件拦截或查看安装日志。"
LangString MSG_SVC_INSTALL_FAIL ${LANG_ENGLISH}     "Failed to register WgxServer service. Inspect antivirus or installation details."

LangString MSG_SVC_START_WARN ${LANG_SIMPCHINESE} "WgxServer 服务已安装，但未能在 15 秒内进入运行状态。若 443 端口已被其他程序占用，请释放端口或改用 8443 后在「服务」中启动 WgxServer。"
LangString MSG_SVC_START_WARN ${LANG_ENGLISH}     "WgxServer service was installed, but did not reach Running state within 15 seconds. Check if the rendezvous port is already in use or inspect Windows Event Viewer."

LangString MSG_UNINST_KEEP_DATA ${LANG_SIMPCHINESE} "是否同时删除服务端数据目录及 WgxNat 规则？$\r$\n$DATADIR$\r$\n$\r$\n点击「否」可保留 state.json、设备密钥与 TLS 证书。"
LangString MSG_UNINST_KEEP_DATA ${LANG_ENGLISH}     "Also delete server state, peer keys, TLS certificates ($DATADIR) and WgxNat?$\r$\n$\r$\nClick No to preserve configuration for future reinstalls."

LangString SHORTCUT_WEBUI ${LANG_SIMPCHINESE} "打开 WGX 服务端管理台"
LangString SHORTCUT_WEBUI ${LANG_ENGLISH}     "Open WGX Server Web UI"

LangString SHORTCUT_STATUS ${LANG_SIMPCHINESE} "查看服务端状态与 Admin Token"
LangString SHORTCUT_STATUS ${LANG_ENGLISH}     "View WGX Server Status & Token"

LangString SHORTCUT_RESET ${LANG_SIMPCHINESE} "重置管理员 Admin Token"
LangString SHORTCUT_RESET ${LANG_ENGLISH}     "Reset WGX Server Admin Token"

LangString SHORTCUT_UNINST ${LANG_SIMPCHINESE} "卸载 WGX 服务端"
LangString SHORTCUT_UNINST ${LANG_ENGLISH}     "Uninstall WGX Server"

; ---------------------------------------------------------------------------
; Variables & Shared Helper Instantiations
; ---------------------------------------------------------------------------
Var DATADIR
Var PUBLIC_ENDPOINT
Var RV_PORT
Var HAS_EXISTING_STATE
Var PURGE_FLAG

Var Dialog
Var TxtEndpoint
Var TxtPort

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
; Validation Helpers
; ---------------------------------------------------------------------------
; ValidateEndpointChars: strict ASCII hostname/IP whitelist, outputs 1 (valid) or 0 (invalid)
Function ValidateEndpointChars
  Exch $0 ; string
  Push $1 ; len
  Push $2 ; index
  Push $3 ; char
  Push $4 ; valid flag
  Push $5 ; whitelist index
  Push $6 ; whitelist char
  Push $7 ; char matched

  StrCpy $4 1
  StrLen $1 $0
  StrCpy $2 0

  ${While} $2 < $1
    StrCpy $3 $0 1 $2
    StrCpy $7 0
    StrCpy $5 0
    ; Whitelist length = 42 (case-insensitive == covers A-Z as well)
    ${While} $5 < 42
      StrCpy $6 "abcdefghijklmnopqrstuvwxyz0123456789.-_:[]" 1 $5
      ${If} $3 == $6
        StrCpy $7 1
        ${ExitWhile}
      ${EndIf}
      IntOp $5 $5 + 1
    ${EndWhile}
    ${If} $7 != 1
      StrCpy $4 0
      ${ExitWhile}
    ${EndIf}
    IntOp $2 $2 + 1
  ${EndWhile}

  StrCpy $0 $4
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; ValidatePort: input on stack, outputs 1 (valid 1..65535) or 0 (invalid)
Function ValidatePort
  Exch $0 ; port string
  Push $1 ; len
  Push $2 ; idx
  Push $3 ; char
  Push $4 ; int value

  StrLen $1 $0
  ${If} $1 == 0
  ${OrIf} $1 > 5
    StrCpy $0 0
    Goto done
  ${EndIf}

  StrCpy $2 0
  ${While} $2 < $1
    StrCpy $3 $0 1 $2
    ${If} $3 != "0"
    ${AndIf} $3 != "1"
    ${AndIf} $3 != "2"
    ${AndIf} $3 != "3"
    ${AndIf} $3 != "4"
    ${AndIf} $3 != "5"
    ${AndIf} $3 != "6"
    ${AndIf} $3 != "7"
    ${AndIf} $3 != "8"
    ${AndIf} $3 != "9"
      StrCpy $0 0
      Goto done
    ${EndIf}
    IntOp $2 $2 + 1
  ${EndWhile}

  IntOp $4 $0 + 0
  ${If} $4 >= 1
  ${AndIf} $4 <= 65535
    StrCpy $0 1
  ${Else}
    StrCpy $0 0
  ${EndIf}

done:
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; ---------------------------------------------------------------------------
; Installer Initialization
; ---------------------------------------------------------------------------
Function .onInit
  !insertmacro CHECK_SINGLE_INSTANCE "Global\WGXServerSetupMutex"
  !insertmacro REQUIRE_WIN64_AND_ADMIN

  Call ResolveProgramData
  Pop $0
  StrCpy $DATADIR "$0\wgx-server"

  StrCpy $PUBLIC_ENDPOINT ""
  StrCpy $RV_PORT "443"

  ${If} ${FileExists} "$DATADIR\state.json"
    StrCpy $HAS_EXISTING_STATE "1"
  ${Else}
    StrCpy $HAS_EXISTING_STATE "0"
  ${EndIf}

  ; Parse optional silent CLI flags: /ENDPOINT=1.2.3.4 /PORT=443
  ${GetParameters} $0
  ${GetOptions} $0 "/ENDPOINT=" $1
  ${IfNot} ${Errors}
    StrCpy $PUBLIC_ENDPOINT $1
  ${EndIf}
  ${GetOptions} $0 "/PORT=" $1
  ${IfNot} ${Errors}
    StrCpy $RV_PORT $1
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Custom Server Configuration Page (nsDialogs)
; ---------------------------------------------------------------------------
Function ServerConfigPageCreate
  !insertmacro MUI_HEADER_TEXT "$(MSG_CFG_TITLE)" "$(MSG_CFG_SUBTITLE)"

  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}

  ${If} $HAS_EXISTING_STATE == "1"
    ${NSD_CreateLabel} 0 12u 100% 36u "$(MSG_CFG_UPGRADE_NOTE)"
    Pop $0
    ${NSD_CreateLabel} 0 56u 100% 24u "$(MSG_CFG_HINT)"
    Pop $0
  ${Else}
    ${NSD_CreateLabel} 0 4u 100% 14u "$(MSG_CFG_ENDPOINT_LBL)"
    Pop $0
    ${NSD_CreateText} 0 20u 100% 14u "$PUBLIC_ENDPOINT"
    Pop $TxtEndpoint

    ${NSD_CreateLabel} 0 44u 100% 14u "$(MSG_CFG_PORT_LBL)"
    Pop $0
    ${NSD_CreateNumber} 0 60u 80u 14u "$RV_PORT"
    Pop $TxtPort

    ${NSD_CreateLabel} 0 86u 100% 30u "$(MSG_CFG_HINT)"
    Pop $0
  ${EndIf}

  nsDialogs::Show
FunctionEnd

Function ServerConfigPageLeave
  ${If} $HAS_EXISTING_STATE == "1"
    Return
  ${EndIf}

  ${NSD_GetText} $TxtEndpoint $PUBLIC_ENDPOINT
  ${NSD_GetText} $TxtPort $RV_PORT

  ${If} $PUBLIC_ENDPOINT != ""
    Push $PUBLIC_ENDPOINT
    Call ValidateEndpointChars
    Pop $0
    ${If} $0 != 1
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(MSG_INVALID_ENDPOINT)"
      Abort
    ${EndIf}
  ${EndIf}

  Push $RV_PORT
  Call ValidatePort
  Pop $0
  ${If} $0 != 1
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(MSG_INVALID_PORT)"
    Abort
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Sections
; ---------------------------------------------------------------------------
Section "$(SEC_CORE_NAME)" SecCore
  SectionIn RO

  DetailPrint "Preparing installation directory: $INSTDIR"
  DetailPrint "Server data directory: $DATADIR"

  ; 1. Stop existing WgxServer cleanly
  Push "${SERVICE_NAME}"
  Call StopServiceWait

  Push "wgx-server.exe"
  Call KillProcessByName
  Sleep 600

  ${If} ${FileExists} "$INSTDIR\wgx-server.exe"
    nsExec::ExecToLog '"$INSTDIR\wgx-server.exe" service uninstall'
    Pop $0
  ${EndIf}
  Push "${SERVICE_NAME}"
  Call DeleteServiceWait

  ; 2. Extract server binary & icon
  SetOutPath "$INSTDIR"
  CreateDirectory "$DATADIR"

  File "${DIST_DIR}/wgx-server.exe"
  File "${DIST_DIR}/wgx.ico"
  File "../LICENSE"

  ; 3. Fresh install: write initial seed state.json and materialize full keys & Admin Token via wgx-server.exe reset-token
  ${IfNot} ${FileExists} "$DATADIR\state.json"
    ; Validate silent-mode CLI values before writing JSON
    ${If} $PUBLIC_ENDPOINT != ""
      Push $PUBLIC_ENDPOINT
      Call ValidateEndpointChars
      Pop $0
      ${If} $0 != 1
        StrCpy $PUBLIC_ENDPOINT ""
      ${EndIf}
    ${EndIf}
    Push $RV_PORT
    Call ValidatePort
    Pop $0
    ${If} $0 != 1
      StrCpy $RV_PORT "443"
    ${EndIf}

    DetailPrint "Initializing fresh state.json (Endpoint='$PUBLIC_ENDPOINT', RendezvousPort=$RV_PORT)..."
    FileOpen $4 "$DATADIR\state.json" w
    FileWrite $4 '{$\r$\n'
    FileWrite $4 '  "version": 1,$\r$\n'
    FileWrite $4 '  "publicEndpoint": "$PUBLIC_ENDPOINT",$\r$\n'
    FileWrite $4 '  "portPoolStart": 22000,$\r$\n'
    FileWrite $4 '  "portPoolEnd": 22999,$\r$\n'
    FileWrite $4 '  "blockedPorts": [11180],$\r$\n'
    FileWrite $4 '  "activeGateEnabled": true,$\r$\n'
    FileWrite $4 '  "rendezvousListenAddr": ":$RV_PORT",$\r$\n'
    ${If} $PUBLIC_ENDPOINT != ""
      ${If} $RV_PORT == "443"
        FileWrite $4 '  "rendezvousPublicUrl": "https://$PUBLIC_ENDPOINT/",$\r$\n'
      ${Else}
        FileWrite $4 '  "rendezvousPublicUrl": "https://$PUBLIC_ENDPOINT:$RV_PORT/",$\r$\n'
      ${EndIf}
      FileWrite $4 '  "tls": { "mode": "self_signed", "selfSignedHosts": ["$PUBLIC_ENDPOINT", "127.0.0.1", "localhost"] },$\r$\n'
    ${Else}
      FileWrite $4 '  "tls": { "mode": "self_signed", "selfSignedHosts": ["127.0.0.1", "localhost"] },$\r$\n'
    ${EndIf}
    FileWrite $4 '  "defaultRouteMode": "exclude_lan"$\r$\n'
    FileWrite $4 '}$\r$\n'
    FileClose $4

    ; Running reset-token loads seed state.json, generates WireGuard keypair & random Admin Token,
    ; and atomically saves the complete normalized state.json to disk.
    DetailPrint "Generating WireGuard server keys and Admin Token..."
    nsExec::ExecToLog '"$INSTDIR\wgx-server.exe" reset-token -data "$DATADIR"'
    Pop $0
  ${Else}
    DetailPrint "Existing state.json preserved at $DATADIR\state.json"
  ${EndIf}

  ; 4. Register WgxServer service (also stages wireguard.dll alongside exe)
  DetailPrint "Installing Windows service ${SERVICE_NAME}..."
  nsExec::ExecToLog '"$INSTDIR\wgx-server.exe" service install -data "$DATADIR"'
  Pop $0

  ${If} $0 != 0
    Push "${SERVICE_NAME}"
    Call QueryServiceState
    Pop $1
    ${If} $1 != ${SVC_STATE_MISSING}
      DetailPrint "Service still present in SCM; reconfiguring binary path..."
      ${DisableX64FSRedirection}
      nsExec::ExecToLog '"$SYSDIR\sc.exe" config "${SERVICE_NAME}" binPath= "\"$INSTDIR\wgx-server.exe\" service run -data \"$DATADIR\"" start= auto'
      Pop $0
      ${EnableX64FSRedirection}
    ${EndIf}
  ${EndIf}

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "$(MSG_SVC_INSTALL_FAIL)"
    Abort
  ${EndIf}

  ; 5. Start WgxServer service
  Push "${SERVICE_NAME}"
  Call StartServiceWait
  Pop $0
  ${If} $0 != 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(MSG_SVC_START_WARN)"
    ${EndIf}
  ${EndIf}

  ; 6. Create Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${SM_FOLDER}"
  WriteINIStr "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_WEBUI).url" "InternetShortcut" "URL" "http://127.0.0.1:19090"
  WriteINIStr "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_WEBUI).url" "InternetShortcut" "IconFile" "$INSTDIR\wgx.ico"
  WriteINIStr "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_WEBUI).url" "InternetShortcut" "IconIndex" "0"

  CreateShortCut "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_STATUS).lnk" \
    "$SYSDIR\cmd.exe" '/k ""$INSTDIR\wgx-server.exe" status -data "$DATADIR""' "$INSTDIR\wgx.ico" 0
  CreateShortCut "$SMPROGRAMS\${SM_FOLDER}\$(SHORTCUT_RESET).lnk" \
    "$SYSDIR\cmd.exe" '/k ""$INSTDIR\wgx-server.exe" reset-token -data "$DATADIR""' "$INSTDIR\wgx.ico" 0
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

  ; Print current status & Admin Token into install details log
  nsExec::ExecToLog '"$INSTDIR\wgx-server.exe" status -data "$DATADIR"'
  Pop $0
SectionEnd

Section "$(SEC_DESKTOP_NAME)" SecDesktop
  WriteINIStr "$DESKTOP\$(SHORTCUT_WEBUI).url" "InternetShortcut" "URL" "http://127.0.0.1:19090"
  WriteINIStr "$DESKTOP\$(SHORTCUT_WEBUI).url" "InternetShortcut" "IconFile" "$INSTDIR\wgx.ico"
  WriteINIStr "$DESKTOP\$(SHORTCUT_WEBUI).url" "InternetShortcut" "IconIndex" "0"
  CreateShortCut "$DESKTOP\$(SHORTCUT_STATUS).lnk" \
    "$SYSDIR\cmd.exe" '/k ""$INSTDIR\wgx-server.exe" status -data "$DATADIR""' "$INSTDIR\wgx.ico" 0
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "$(DESC_CORE)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "$(DESC_DESKTOP)"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function OpenServerConsoleAndToken
  ExecShell "open" "http://127.0.0.1:19090"
  Exec '"$SYSDIR\cmd.exe" /k ""$INSTDIR\wgx-server.exe" status -data "$DATADIR""'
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
    StrCpy $DATADIR "$0\wgx-server"
  ${EndIf}

  StrCpy $PURGE_FLAG "0"
  ${GetParameters} $0
  ${GetOptions} $0 "/PURGE" $1
  ${IfNot} ${Errors}
    StrCpy $PURGE_FLAG "1"
  ${EndIf}
FunctionEnd

Section "Uninstall"
  DetailPrint "Stopping and uninstalling WgxServer service..."
  Push "${SERVICE_NAME}"
  Call un.StopServiceWait

  ${If} ${FileExists} "$INSTDIR\wgx-server.exe"
    nsExec::ExecToLog '"$INSTDIR\wgx-server.exe" service uninstall'
    Pop $0
  ${EndIf}
  Push "${SERVICE_NAME}"
  Call un.DeleteServiceWait

  Push "wgx-server.exe"
  Call un.KillProcessByName
  Sleep 600

  ; Remove WGX-specific firewall rules
  DetailPrint "Removing WGX Windows Firewall rules..."
  ${DisableX64FSRedirection}
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="WGX-Server-UDP"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="WGX-Server-HTTPS"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="WGX-Server-HTTP01"'
  Pop $0
  ${EnableX64FSRedirection}

  ; Remove shortcuts
  Delete "$DESKTOP\打开 WGX 服务端管理台.url"
  Delete "$DESKTOP\Open WGX Server Web UI.url"
  Delete "$DESKTOP\查看服务端状态与 Admin Token.lnk"
  Delete "$DESKTOP\View WGX Server Status & Token.lnk"
  RMDir /r "$SMPROGRAMS\${SM_FOLDER}"

  ; Remove installed program files
  Delete "$INSTDIR\wgx-server.exe"
  Delete "$INSTDIR\wgx.ico"
  Delete "$INSTDIR\wireguard.dll"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; Optionally remove server state, keys, certificates, and WgxNat
  ${If} ${FileExists} "$DATADIR\*.*"
    ${If} $PURGE_FLAG == "1"
      DetailPrint "Purging server data directory and WgxNat..."
      ${DisableX64FSRedirection}
      nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Remove-NetNat -Name WgxNat -Confirm:$$false -ErrorAction SilentlyContinue"'
      Pop $0
      ${EnableX64FSRedirection}
      RMDir /r "$DATADIR"
    ${ElseIfNot} ${Silent}
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(MSG_UNINST_KEEP_DATA)" IDYES`
        DetailPrint "Removing server data directory and WgxNat..."
        ${DisableX64FSRedirection}
        nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Remove-NetNat -Name WgxNat -Confirm:$$false -ErrorAction SilentlyContinue"'
        Pop $0
        ${EnableX64FSRedirection}
        RMDir /r "$DATADIR"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  DeleteRegKey HKLM "${REG_UNINSTALL}"
SectionEnd
