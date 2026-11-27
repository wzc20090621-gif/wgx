package serverweb

import "embed"

// Assets contains the self-contained single-page management UI files embedded into wgx-server.
//
//go:embed index.html style.css app.js
var Assets embed.FS
