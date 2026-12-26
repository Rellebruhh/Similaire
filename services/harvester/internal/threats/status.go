// Package threats fetches the threat lists and asks the DNS filter.
package threats

import "time"

// Status says how many entries a threat list had and when it was read. It goes into the manifest.
type Status struct {
	Name      string    `json:"name"`
	Entries   int       `json:"entries"`
	FetchedAt time.Time `json:"fetched_at"`
}
