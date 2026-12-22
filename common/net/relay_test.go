package net_test

import (
	"io"
	"net"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/stretchr/testify/require"
)

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()

	var accepted *net.TCPConn
	acceptErr := make(chan error, 1)
	go func() {
		var err error
		accepted, err = ln.AcceptTCP()
		acceptErr <- err
	}()

	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	require.NoError(t, <-acceptErr)

	t.Cleanup(func() {
		_ = client.Close()
		_ = accepted.Close()
	})
	return client, accepted
}

func TestRelayHalfCloseTimeoutClosesSilentPeer(t *testing.T) {
	old := N.HalfCloseTimeout()
	N.SetHalfCloseTimeout(150 * time.Millisecond)
	defer N.SetHalfCloseTimeout(old)

	leftClient, leftServer := tcpPair(t)
	rightServer, rightClient := tcpPair(t)

	done := make(chan struct{})
	go func() {
		N.Relay(leftServer, rightServer)
		close(done)
	}()

	// Exchange a byte to ensure splice/copy is established
	_, err := leftClient.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(rightClient, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))

	// Left half-closes (sends FIN), rightClient stays completely silent and never sends FIN.
	require.NoError(t, leftClient.CloseWrite())
	// rightClient should observe EOF from leftClient.
	_, err = rightClient.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	// Relay must terminate shortly after HalfCloseTimeout instead of hanging forever.
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Relay hung indefinitely on half-closed silent peer")
	}
}

func TestRelayHalfCloseExtendsWhileDataFlows(t *testing.T) {
	old := N.HalfCloseTimeout()
	N.SetHalfCloseTimeout(180 * time.Millisecond)
	defer N.SetHalfCloseTimeout(old)

	leftClient, leftServer := tcpPair(t)
	rightServer, rightClient := tcpPair(t)

	done := make(chan struct{})
	go func() {
		N.Relay(leftServer, rightServer)
		close(done)
	}()

	// Left half-closes (e.g. HTTP client finished sending request, waiting for streaming response)
	require.NoError(t, leftClient.CloseWrite())
	_, err := rightClient.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	// Right keeps sending chunks every 70ms for > 350ms (well past 180ms timeout)
	for i := 0; i < 5; i++ {
		time.Sleep(70 * time.Millisecond)
		_, err := rightClient.Write([]byte("chunk"))
		require.NoError(t, err)
		buf := make([]byte, 5)
		_, err = io.ReadFull(leftClient, buf)
		require.NoError(t, err)
		require.Equal(t, "chunk", string(buf))
	}

	// Now right finishes cleanly
	require.NoError(t, rightClient.Close())

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Relay did not finish cleanly after both sides closed")
	}
}

func TestRelayHalfCloseTimeoutClosesSilentClientOnRemoteEOF(t *testing.T) {
	old := N.HalfCloseTimeout()
	N.SetHalfCloseTimeout(150 * time.Millisecond)
	defer N.SetHalfCloseTimeout(old)

	leftClient, leftServer := tcpPair(t)
	rightServer, rightClient := tcpPair(t)

	done := make(chan struct{})
	go func() {
		N.Relay(leftServer, rightServer)
		close(done)
	}()

	// Remote (right) sends response and closes write, client (left) stays silent without sending FIN.
	_, err := rightClient.Write([]byte("resp"))
	require.NoError(t, err)
	require.NoError(t, rightClient.CloseWrite())

	buf := make([]byte, 4)
	_, err = io.ReadFull(leftClient, buf)
	require.NoError(t, err)
	require.Equal(t, "resp", string(buf))
	_, err = leftClient.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	// Relay must close the silent client side after HalfCloseTimeout.
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Relay hung indefinitely when remote closed and client stayed silent")
	}
}