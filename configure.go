package http2

import (
	"crypto/tls"
	"errors"
	"net"

	"github.com/valyala/fasthttp"
)

// ErrServerSupport indicates whether the server supports HTTP/2 or not.
var ErrServerSupport = errors.New("server doesn't support HTTP/2")

func configureDialer(d *Dialer) {
	if d.TLSConfig == nil {
		d.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
		}
	}

	tlsConfig := d.TLSConfig

	emptyServerName := tlsConfig.ServerName == ""
	if emptyServerName {
		host, _, err := net.SplitHostPort(d.Addr)
		if err != nil {
			host = d.Addr
		}

		tlsConfig.ServerName = host
	}

	tlsConfig.NextProtos = append(tlsConfig.NextProtos, "h2")
}

// ClientFrom returns the HTTP/2 client backing hc, or nil if hc has not been
// configured for HTTP/2 by ConfigureClient.
//
// Use it to reach Client.Close and release the connections, which fasthttp
// cannot do: its RoundTripper has no close hook, so
// HostClient.CloseIdleConnections leaves HTTP/2 connections running.
func ClientFrom(hc *fasthttp.HostClient) *Client {
	cl, _ := hc.Transport.(*Client)

	return cl
}

// ConfigureClient configures the fasthttp.HostClient to run over HTTP/2.
//
// It dials the host eagerly to negotiate HTTP/2 through TLS ALPN: it
// returns ErrServerSupport when the server doesn't speak HTTP/2 (leaving
// the HostClient on HTTP/1.1, with its TLS config restored), and it fails
// when the host is unreachable. The client side requires TLS: there is no
// cleartext (h2c) client, only the server supports h2c (see ServeConn).
//
// A fasthttp.Client (as opposed to a HostClient) can use HTTP/2 through
// its ConfigureClient hook, treating ErrServerSupport as "stay on
// HTTP/1.1":
//
//	c := &fasthttp.Client{
//		ConfigureClient: func(hc *fasthttp.HostClient) error {
//			err := http2.ConfigureClient(hc, http2.ClientOpts{})
//			if errors.Is(err, http2.ErrServerSupport) {
//				return nil // not an HTTP/2 host: it stays on HTTP/1.1
//			}
//			return err
//		},
//	}
//
// Mind that fasthttp invokes the hook — and therefore this eager dial —
// under the client's internal host-map lock: the first request to a slow
// or unreachable host delays the first request to every other host. That
// is fine for a fixed set of known backends; latency-sensitive clients
// talking to arbitrary hosts should stick to per-host HostClients.
func ConfigureClient(c *fasthttp.HostClient, opts ClientOpts) error {
	emptyServerName := c.TLSConfig != nil && c.TLSConfig.ServerName == ""

	d := &Dialer{
		Addr:      c.Addr,
		TLSConfig: c.TLSConfig,
		NetDial:   c.Dial,
	}

	cl := createClient(d, opts)
	cl.conns.Init()

	_, _, err := cl.createConn()
	if err != nil {
		if errors.Is(err, ErrServerSupport) && c.TLSConfig != nil { // remove added config settings
			for i := range c.TLSConfig.NextProtos {
				if c.TLSConfig.NextProtos[i] == "h2" {
					c.TLSConfig.NextProtos = append(c.TLSConfig.NextProtos[:i], c.TLSConfig.NextProtos[i+1:]...)
				}
			}

			if emptyServerName {
				c.TLSConfig.ServerName = ""
			}
		}

		return err
	}

	c.IsTLS = true
	c.TLSConfig = d.TLSConfig

	c.Transport = cl

	return nil
}

// ConfigureServer configures the fasthttp server to handle
// HTTP/2 connections. The HTTP/2 connection can be only
// established if the fasthttp server is using TLS.
//
// Future implementations may support HTTP/2 through plain TCP.
//
// This package currently supports the following fasthttp.Server settings:
//   - Handler: Obviously, the handler is taken from the Server.
//   - ReadTimeout: Will cancel a stream if the client takes more than ReadTimeout
//     to send a request. This option NEVER closes the connection.
//   - IdleTimeout: Will close the connection if the client doesn't send a request
//     within the IdleTimeout. This option ignores any PING/PONG mechanism.
//     To disable the option you can set it to zero. No value is taken by default,
//     which means that by default ALL connections are open until either endpoint
//     closes the connection.
//   - MaxRequestBodySize: Requests with a body over the limit are answered with
//     a 413 without reaching the handler, and the stream is reset with NO_ERROR
//     (RFC 9113, section 8.1.1) so the client can stop the upload; the exceeding
//     payload is never buffered. Zero means fasthttp.DefaultMaxRequestBodySize.
//   - ReadBufferSize: Limits the decoded size of a request's header list, the
//     same way it caps HTTP/1 headers. Over-limit requests are answered with a
//     431 without reaching the handler; header blocks growing several times
//     past the limit (a CONTINUATION flood) close the connection with
//     ENHANCE_YOUR_CALM. The limit is advertised as
//     SETTINGS_MAX_HEADER_LIST_SIZE. Zero means 4096, fasthttp's default
//     buffer size.
//   - ErrorHandler: Called for the errors the HTTP/2 server generates itself
//     (fasthttp.ErrBodyTooLarge, http2.ErrTooLargeHeaders); the response it
//     builds is sent instead of the default one.
func ConfigureServer(s *fasthttp.Server, cnf ServerConfig) *Server {
	cnf.defaults()

	s2 := &Server{
		s:   s,
		cnf: cnf,
	}

	s.NextProto(H2TLSProto, s2.ServeConn)

	return s2
}

// ConfigureServerAndConfig configures the fasthttp server to handle HTTP/2 connections
// and your own tlsConfig file. If you are NOT using your own tls config, you may want to use ConfigureServer.
func ConfigureServerAndConfig(s *fasthttp.Server, tlsConfig *tls.Config) *Server {
	s2 := &Server{
		s: s,
	}

	s.NextProto(H2TLSProto, s2.ServeConn)
	tlsConfig.NextProtos = append(tlsConfig.NextProtos, H2TLSProto)

	return s2
}

var ErrNotAvailableStreams = errors.New("ran out of available streams")
