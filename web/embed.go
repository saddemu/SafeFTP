// Package web embeds the fingerprinted frontend assets built by web/build.mjs.
package web

import "embed"

// Dist holds web/dist: hashed assets, their .br/.gz siblings and manifest.json.
// The all: prefix keeps the package compiling on a fresh clone, where only
// dist/.keep exists.
//
//go:embed all:dist
var Dist embed.FS
