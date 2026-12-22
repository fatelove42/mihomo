package net

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"

	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/bufio"
	"github.com/metacubex/sing/common/network"
)

var NewExtendedConn = bufio.NewExtendedConn
var NewExtendedWriter = bufio.NewExtendedWriter
var NewExtendedReader = bufio.NewExtendedReader

type ExtendedConn = network.ExtendedConn
type ExtendedWriter = network.ExtendedWriter
type ExtendedReader = network.ExtendedReader

var WriteBuffer = bufio.WriteBuffer

type ReadWaitOptions = network.ReadWaitOptions

var NewReadWaitOptions = network.NewReadWaitOptions
var CalculateFrontHeadroom = network.CalculateFrontHeadroom
var CalculateRearHeadroom = network.CalculateRearHeadroom

type ReaderWithUpstream = network.ReaderWithUpstream
type WithUpstreamReader = network.WithUpstreamReader
type WriterWithUpstream = network.WriterWithUpstream
type WithUpstreamWriter = network.WithUpstreamWriter
type WithUpstream = common.WithUpstream

var UnwrapReader = network.UnwrapReader
var UnwrapWriter = network.UnwrapWriter

func NewDeadlineConn(conn net.Conn) ExtendedConn {
	if deadline.IsPipe(conn) || deadline.IsPipe(UnwrapReader(conn)) {
		return NewExtendedConn(conn) // pipe always have correctly deadline implement
	}
	if deadline.IsConn(conn) || deadline.IsConn(UnwrapReader(conn)) {
		return NewExtendedConn(conn) // was a *deadline.Conn
	}
	return deadline.NewConn(conn)
}

func NeedHandshake(conn any) bool {
	if earlyConn, isEarlyConn := common.Cast[network.EarlyConn](conn); isEarlyConn && earlyConn.NeedHandshake() {
		return true
	}
	return false
}

type CountFunc = network.CountFunc

var Pipe = deadline.Pipe

func closeWrite(writer io.Closer) error {
	if c, ok := common.Cast[network.WriteCloser](writer); ok {
		return c.CloseWrite()
	}
	return writer.Close()
}

var halfCloseTimeout atomic.Int64

func init() {
	halfCloseTimeout.Store(int64(600 * time.Second))
}

// HalfCloseTimeout returns the idle timeout applied after one side of a Relay
// reaches EOF cleanly and half-closes the peer.
func HalfCloseTimeout() time.Duration {
	return time.Duration(halfCloseTimeout.Load())
}

// SetHalfCloseTimeout sets the half-close idle timeout for Relay (<= 0 disables it).
func SetHalfCloseTimeout(d time.Duration) {
	halfCloseTimeout.Store(int64(d))
}

// relayActivityConn wraps a net.Conn as a ReadCounter/WriteCounter without
// implementing ReaderWithUpstream/WriterWithUpstream so bufio.Copy registers
// the activity callback while still unwrapping down to syscall.Conn for splice.
type relayActivityConn struct {
	net.Conn
	activity *atomic.Int64
}

func (c *relayActivityConn) Upstream() any {
	return c.Conn
}

func (c *relayActivityConn) UnwrapReader() (io.Reader, []CountFunc) {
	return c.Conn, []CountFunc{func(n int64) {
		if n > 0 {
			c.activity.Store(time.Now().UnixNano())
		}
	}}
}

func (c *relayActivityConn) UnwrapWriter() (io.Writer, []CountFunc) {
	return c.Conn, []CountFunc{func(n int64) {
		if n > 0 {
			c.activity.Store(time.Now().UnixNano())
		}
	}}
}

// Relay copies between left and right bidirectionally.
// like [bufio.CopyConn] but remove unneeded [context.Context] handle and the cost of [task.Group]
func Relay(leftConn, rightConn net.Conn) {
	defer func() {
		_ = leftConn.Close()
		_ = rightConn.Close()
	}()

	var leftActivity atomic.Int64
	var rightActivity atomic.Int64
	now := time.Now().UnixNano()
	leftActivity.Store(now)
	rightActivity.Store(now)

	leftWrapped := &relayActivityConn{Conn: leftConn, activity: &leftActivity}
	rightWrapped := &relayActivityConn{Conn: rightConn, activity: &rightActivity}

	var halfClosed atomic.Bool
	done := make(chan struct{})
	defer close(done)

	startHalfCloseGuard := func(target net.Conn, activity *atomic.Int64) {
		timeout := HalfCloseTimeout()
		if timeout <= 0 || !halfClosed.CompareAndSwap(false, true) {
			return
		}
		go func() {
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			for {
				select {
				case <-done:
					return
				case <-timer.C:
					last := time.Unix(0, activity.Load())
					remaining := timeout - time.Since(last)
					if remaining <= 0 {
						_ = target.SetReadDeadline(time.Now())
						_ = target.Close()
						return
					}
					timer.Reset(remaining)
				}
			}
		}()
	}

	ch := make(chan struct{})
	go func() {
		_, err := bufio.Copy(leftWrapped, rightWrapped)
		if err == nil {
			_ = closeWrite(leftConn)
			leftActivity.Store(time.Now().UnixNano())
			startHalfCloseGuard(leftConn, &leftActivity)
		} else {
			_ = leftConn.Close()
		}
		close(ch)
	}()

	_, err := bufio.Copy(rightWrapped, leftWrapped)
	if err == nil {
		_ = closeWrite(rightConn)
		rightActivity.Store(time.Now().UnixNano())
		startHalfCloseGuard(rightConn, &rightActivity)
	} else {
		_ = rightConn.Close()
	}
	<-ch
}
