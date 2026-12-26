//go:build race

package snapshot

// The race detector multiplies memory and time several times, so the limits of TestLargeCatalog mean nothing under it.
const raceEnabled = true
