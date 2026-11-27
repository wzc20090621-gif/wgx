module wgx

go 1.26.0

require (
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	golang.org/x/crypto v0.57.0
	golang.org/x/net v0.59.0
	golang.org/x/sys v0.48.0
	golang.zx2c4.com/wireguard/windows v0.0.0-00010101000000-000000000000
)

require golang.org/x/text v0.42.1-0.20260918223412-6dcc5b674302 // indirect

replace golang.zx2c4.com/wireguard/windows => ./third_party/wireguard-windows
