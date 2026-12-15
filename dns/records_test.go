package dns

import (
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestDNSRecordHubPublishSubscribeAndLimit(t *testing.T) {
	ClearDNSRecords()
	defer ClearDNSRecords()

	sub := SubscribeDNSRecords()
	defer UnsubscribeDNSRecords(sub)

	req := new(D.Msg)
	req.SetQuestion("api.example.com.", D.TypeA)

	resp := new(D.Msg)
	resp.SetReply(req)
	resp.Answer = []D.RR{
		&D.A{
			Hdr: D.RR_Header{Name: "api.example.com.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34"),
		},
	}

	recordDNSQuery("inbound", "fakeip", req, resp, nil, 1500*time.Microsecond)

	select {
	case rec := <-sub:
		require.Equal(t, "api.example.com", rec.Domain)
		require.Equal(t, "A", rec.QType)
		require.Equal(t, "inbound", rec.Source)
		require.Equal(t, "fakeip", rec.DNSType)
		require.Equal(t, "NOERROR", rec.RCode)
		require.Equal(t, []string{"93.184.216.34"}, rec.Answers)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for DNS record")
	}

	recent := RecentDNSRecords(10)
	require.Len(t, recent, 1)
	require.Equal(t, "api.example.com", recent[0].Domain)

	ClearDNSRecords()
	require.Empty(t, RecentDNSRecords(10))
}
