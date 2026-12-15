package admission

import "strings"

// AgentPrime is a 128-digit prime; hyphens are display only.
const AgentPrime = "10000000002302459292542481127940628327441188584013788090489712278453983477596567453385610561720257265441522968022086398393712641"

func ReservedNumbers() []string {
	out := []string{AgentPrime}
	for d := '0'; d <= '9'; d++ {
		out = append(out, strings.Repeat(string(d), 128))
	}
	return out
}

func IsReserved(number string) bool {
	for _, n := range ReservedNumbers() {
		if number == n {
			return true
		}
	}
	return false
}
