# Contributing to WGX

Thank you for contributing to **WGX**!

## Development Prerequisites

- **Go**: `1.26+` (for `wgx-server`, `wgx-client`, `wgx-tray`, and core `pkg/*` libraries)
- **Windows SDK / Host**: Windows 10/11 or Windows Server 2019+ (`amd64`) for `winipcfg` / `wgnt` / `tray` compilation and Windows tests
- **Android**: JDK 21 + Android SDK 36 (`wgx/android`, Gradle 9.3.1 / AGP 9.1.0)

## Running Tests Before Submitting

```powershell
# Go vet & unit tests (from wgx/)
cd wgx
go vet ./...
go test -count=1 ./...
```

```bash
# Android unit tests (from wgx/android/)
cd wgx/android
./gradlew testDebugUnitTest --no-daemon
```

If you modify deployment scripts in `wgx/deploy/*.ps1`, keep UTF-8 with BOM encoding for Windows PowerShell 5.1 compatibility and validate syntax with `[System.Management.Automation.Language.Parser]::ParseFile`.

## Pull Request Guidelines

1. Keep `wgx/` self-contained — avoid adding external sibling repository dependencies outside `wgx/`.
2. Never commit `dist/`, `.tools/`, `state.json`, `client.json`, private keys, real server IPs, or personal domain names (use RFC 5737 documentation IPs such as `203.0.113.10` and `vpn.example.com` in examples and tests).
3. Update relevant documentation (`README.md`, `README_EN.md`, `docs/`) when adding CLI flags, configuration fields, or protocol changes.
