package http2

import (
	"container/list"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
)

const (
	DefaultPingInterval    = time.Second * 3
	DefaultMaxResponseTime = time.Minute
)

// ClientOpts defines the client options for the HTTP/2 connection.
type ClientOpts struct {
	// PingInterval defines the interval in which the client will ping the server.
	//
	// An interval of 0 will make the library to use DefaultPingInterval. Because ping intervals can't be disabled.
	PingInterval time.Duration

	// MaxResponseTime defines a timeout to wait for the server's response.
	// If the server doesn't reply within MaxResponseTime the stream will be canceled.
	//
	// If MaxResponseTime is 0, DefaultMaxResponseTime will be used.
	// If MaxResponseTime is <0, the max response timeout check will be disabled.
	MaxResponseTime time.Duration

	// OnRTT is assigned to every client after creation, and the handler
	// will be called after every RTT measurement (after receiving a PONG message).
	OnRTT func(time.Duration)
}

func (opts *ClientOpts) sanitize() {
	if opts.MaxResponseTime == 0 {
		opts.MaxResponseTime = DefaultMaxResponseTime
	}

	if opts.PingInterval <= 0 {
		opts.PingInterval = DefaultPingInterval
	}
}

// Ctx represents a context for a stream. Every stream is related to a context.
type Ctx struct {
	Request  *fasthttp.Request
	Response *fasthttp.Response
	Err      chan error

	streamID atomic.Uint32

	// sendWindow is the stream's send-window delta: the server's
	// WINDOW_UPDATEs minus the DATA sent; the effective window adds the
	// server's INITIAL_WINDOW_SIZE. Guarded by Conn.sendMu.
	sendWindow int64

	// bodySending marks that a sender goroutine still holds the Request:
	// resolving must wait for it, or the caller would recycle the request
	// under the sender's feet. finishPending/finishErr carry the deferred
	// resolution the sender delivers on exit. Guarded by Conn.sendMu.
	bodySending   bool
	finishPending bool
	finishErr     error

	// headerBlock gathers the response header block until END_HEADERS:
	// only the whole block decodes. blockEndStream remembers END_STREAM
	// from the HEADERS frame that opened it. Both belong to the readLoop.
	headerBlock    []byte
	blockEndStream bool

	// mu is held by a connection loop while it works on Request or
	// Response; done marks that the caller took them back.
	mu   sync.Mutex
	done bool

	// conn is the connection of the request, for the cancel timer.
	conn atomic.Pointer[Conn]
	// timer cancels the request after ClientOpts.MaxResponseTime.
	timer *time.Timer
}

var clientCtxPool = sync.Pool{
	New: func() any {
		return &Ctx{
			Err: make(chan error, 1),
		}
	},
}

// timeout cancels the request, it runs on the cancel timer.
func (ctx *Ctx) timeout() {
	// cancel waits out a body sender that may still hold the request
	ctx.conn.Load().cancel(ctx)
}

// acquire locks the Ctx for a connection loop to work on its Request or
// Response. It reports false, without locking, once the caller took them
// back.
func (ctx *Ctx) acquire() bool {
	ctx.mu.Lock()

	if ctx.done {
		ctx.mu.Unlock()

		return false
	}

	return true
}

// resolve will resolve the context, meaning that provided an error,
func (ctx *Ctx) resolve(err error) {
	defer func() {
		_ = recover()
	}()

	select {
	case ctx.Err <- err:
	default:
	}
}

type Client struct {
	d *Dialer

	opts ClientOpts

	lck    sync.Mutex
	conns  list.List
	closed bool
}

// ErrClientClosed is returned by RoundTrip after the Client has been closed.
var ErrClientClosed = errors.New("client is closed")

// Close closes every connection the client holds and stops it from opening
// new ones. Each connection runs a read and a write goroutine, so a client
// that is dropped without being closed leaks them and the connection's
// buffers.
//
// A closed Client cannot be reused.
func (cl *Client) Close() error {
	cl.lck.Lock()

	if cl.closed {
		cl.lck.Unlock()
		return nil
	}

	cl.closed = true

	conns := make([]*Conn, 0, cl.conns.Len())
	for e := cl.conns.Front(); e != nil; e = e.Next() {
		conns = append(conns, e.Value.(*Conn))
	}

	cl.conns.Init()

	// closing a connection calls back into onConnectionDropped, which
	// takes the lock
	cl.lck.Unlock()

	var err error

	for _, c := range conns {
		if cerr := c.Close(); cerr != nil && !errors.Is(cerr, io.EOF) && err == nil {
			err = cerr
		}
	}

	return err
}

func createClient(d *Dialer, opts ClientOpts) *Client {
	opts.sanitize()

	cl := &Client{
		d:    d,
		opts: opts,
	}

	return cl
}

func (cl *Client) onConnectionDropped(c *Conn) {
	cl.lck.Lock()
	defer cl.lck.Unlock()

	// no replacement for a connection that was closed on purpose
	if cl.closed {
		return
	}

	for e := cl.conns.Front(); e != nil; e = e.Next() {
		if e.Value.(*Conn) == c {
			cl.conns.Remove(e)

			_, _, _ = cl.createConn()

			break
		}
	}
}

func (cl *Client) createConn() (*Conn, *list.Element, error) {
	c, err := cl.d.Dial(ConnOpts{
		PingInterval: cl.d.PingInterval,
		OnDisconnect: cl.onConnectionDropped,
	})
	if err != nil {
		return nil, nil, err
	}

	return c, cl.conns.PushFront(c), nil
}

var ErrRequestCanceled = errors.New("request timed out")

// pickConn returns a connection with room for another stream, dialing one
// if none of the connections the client holds has any.
func (cl *Client) pickConn() (*Conn, error) {
	cl.lck.Lock()
	defer cl.lck.Unlock()

	if cl.closed {
		return nil, ErrClientClosed
	}

	// walk what there is, dropping the closed connections, and dial at most
	// one replacement: a server that advertises no concurrent streams must
	// not keep the client dialing for ever
	var next *list.Element

	for e := cl.conns.Front(); e != nil; e = next {
		next = e.Next()

		c := e.Value.(*Conn)

		if c.Closed() {
			cl.conns.Remove(e)
			continue
		}

		if c.CanOpenStream() {
			return c, nil
		}
	}

	c, _, err := cl.createConn()

	return c, err
}

// roundTripAttempts bounds how many connections one request tries before
// giving up. A retry only happens when the request never reached the wire.
const roundTripAttempts = 4

func (cl *Client) RoundTrip(_ *fasthttp.HostClient, req *fasthttp.Request, res *fasthttp.Response) (retry bool, err error) {
	for attempt := 0; ; attempt++ {
		err = cl.roundTripOnce(req, res)
		if err == nil {
			return false, nil
		}

		if !retryable(err) {
			// ErrStreamRefused means the server didn't process the
			// stream: fasthttp may retry it under its own policy
			// (RetryIf/idempotency)
			return errors.Is(err, ErrStreamRefused), err
		}

		// nothing went out, so the request can go on another connection
		// whatever its method is: pickConn skips the connection that just
		// turned it away
		if attempt == roundTripAttempts-1 {
			return true, err
		}
	}
}

// retryable reports whether the request definitely did not reach the server.
func retryable(err error) bool {
	return errors.Is(err, ErrConnectionClosed) ||
		errors.Is(err, ErrNotAvailableStreams) ||
		errors.Is(err, ErrNoMoreStreamIDs)
}

func (cl *Client) roundTripOnce(req *fasthttp.Request, res *fasthttp.Response) error {
	c, err := cl.pickConn()
	if err != nil {
		return err
	}

	ctx := clientCtxPool.Get().(*Ctx)

	// a result that landed after the previous request was answered
	select {
	case <-ctx.Err:
	default:
	}

	ctx.Request = req
	ctx.Response = res
	ctx.conn.Store(c)

	stopped := true

	if cl.opts.MaxResponseTime > 0 {
		if ctx.timer == nil {
			ctx.timer = time.AfterFunc(cl.opts.MaxResponseTime, ctx.timeout)
		} else {
			ctx.timer.Reset(cl.opts.MaxResponseTime)
		}
	}

	c.Write(ctx)

	err = <-ctx.Err

	if cl.opts.MaxResponseTime > 0 {
		stopped = ctx.timer.Stop()
	}

	// the loops may still be part way through this request (a frame being
	// read into the Response when the cancel timer fired, or a teardown):
	// wait for them to let go and keep them from touching it again, as the
	// caller reuses Request and Response as soon as this returns
	ctx.mu.Lock()
	ctx.done = true
	ctx.mu.Unlock()

	// only an answered request is known to be out of the connection's
	// hands, any other Ctx is left to the garbage collector
	if err == nil && stopped {
		ctx.Request = nil
		ctx.Response = nil
		ctx.conn.Store(nil)
		ctx.streamID.Store(0)
		ctx.sendWindow = 0
		ctx.finishPending = false
		ctx.finishErr = nil
		ctx.headerBlock = ctx.headerBlock[:0]
		ctx.blockEndStream = false
		ctx.done = false

		clientCtxPool.Put(ctx)
	}

	// Err is never closed: the connection can still resolve this request
	// after the return, and the send is non-blocking

	return err
}
