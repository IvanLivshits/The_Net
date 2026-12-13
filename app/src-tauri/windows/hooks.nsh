!define NET_WEBVIEW2_KEY "Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

!macro NET_WEBVIEW2_READ ROOT PATH
  ${If} $R0 == ""
  ${OrIf} $R0 == "0.0.0.0"
    ReadRegStr $R0 ${ROOT} "${PATH}\${NET_WEBVIEW2_KEY}" "pv"
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  Push $R0
  StrCpy $R0 ""
  !insertmacro NET_WEBVIEW2_READ HKLM "SOFTWARE\WOW6432Node"
  !insertmacro NET_WEBVIEW2_READ HKLM "SOFTWARE"
  !insertmacro NET_WEBVIEW2_READ HKCU "SOFTWARE"
  ${If} $R0 == ""
  ${OrIf} $R0 == "0.0.0.0"
    MessageBox MB_ICONSTOP|MB_OK "The Net needs the Microsoft Edge WebView2 Runtime, and this computer does not have it.$\n$\nThis installer downloads nothing. Get the $\"Evergreen Standalone Installer$\" of the WebView2 Runtime from Microsoft, install it, and start this installer again.$\n$\nNothing was installed." /SD IDOK
    Pop $R0
    Abort
  ${EndIf}
  Pop $R0
!macroend
