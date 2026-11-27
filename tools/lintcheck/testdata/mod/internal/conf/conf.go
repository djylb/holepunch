// Package conf has a variable written by another package.
package conf

// Limit exercises a write from another package without any readers.
//
//goland:noinspection GoUnusedGlobalVariable
var Limit = 3 // want "noglobalstate"
