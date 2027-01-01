package forensics

import (
	"fmt"
	"strings"
	"testing"
)

func TestWinExtEventQuerySysmonProcessBudget(t *testing.T) {
	_, query := winExtEventQuery(1)
	for _, line := range strings.Split(query, "\n") {
		if !strings.Contains(line, "Name='"+winExtSysmon+"'") {
			continue
		}
		for id, limit := range map[int]int{1: 1000, 3: 250} {
			want := fmt.Sprintf("@{XPath='*[System[EventID=%d and TimeCreated[timediff(@SystemTime) <= 86400000]]]';SkipMachine=$false;Limit=%d}", id, limit)
			if !strings.Contains(line, want) {
				t.Errorf("missing bounded Sysmon event %d query with limit %d", id, limit)
			}
		}
		return
	}
	t.Fatal("missing Sysmon query")
}
