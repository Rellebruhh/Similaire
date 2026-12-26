package threats

// The tests of the package see two of its unexported helpers and one limit.

var (
	ValidHost    = validHost
	ValidAddress = validAddress
)

// SetMaxUnpackedForTest sets the most that a zip may unpack to, and returns what puts the old limit back.
func SetMaxUnpackedForTest(n int64) func() {
	old := maxUnpacked
	maxUnpacked = n
	return func() { maxUnpacked = old }
}
