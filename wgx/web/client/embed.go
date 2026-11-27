package clientweb

import "embed"

// Assets holds the self-contained single-page Windows client Web console files.
//
//go:embed index.html style.css app.js
var Assets embed.FS
