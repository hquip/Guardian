package dataai

import (
	"testing"

	"guardian/model"
)

func TestKafkaConnectRESTDefault(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         bool
	}{
		{"default", "# listeners and rest.host.name are omitted\n", true},
		{"loopback host", "rest.host.name=127.0.0.1\n", false},
		{"loopback listener", "listeners=http://localhost:8083\n", false},
		{"authentication extension", "rest.extension.classes=example.AuthExtension\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := fixture(t, t.TempDir(), "connect-distributed.properties", tc.config)
			c := testCheck("Kafka")
			kafka(c, service{configs: []string{path}})
			if tc.want {
				requireFindings(t, c, model.RiskHigh, "Connect REST 未配置认证扩展")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}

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
