package dataai

import (
	"testing"

	"guardian/model"
)

func TestActiveMQAnonymousAccessAllowed(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"TrUe", true}, {"false", false}, {"", false}} {
		t.Run(tc.value, func(t *testing.T) {
			c := testCheck("ActiveMQ")
			c.activeXML("activemq.xml", []byte(`<beans><broker><plugins><simpleAuthenticationPlugin anonymousAccessAllowed="`+tc.value+`"/></plugins></broker></beans>`))
			if tc.want {
				requireFindings(t, c, model.RiskHigh, "Broker 未要求认证")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}
