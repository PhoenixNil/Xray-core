package anytls

import (
	"context"
	"crypto/sha256"
	"io"
	stdnet "net"
	"testing"
	"testing/synctest"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	sessionctx "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const testPassword = "password"

// discardLog replaces the default handler, whose worker goroutine synctest
// cannot wait for.
type discardLog struct{}

func (discardLog) Handle(log.Message) {}

func init() {
	log.RegisterHandler(discardLog{})
}

// dialFunc stands in for the outbound's transport.
type dialFunc func(ctx context.Context) (stat.Connection, error)

func (f dialFunc) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	return f(ctx)
}

func newDialingTestClient(dial dialFunc) *Client {
	scheme := getDefaultPaddingScheme()
	return &Client{
		parent:        &proxyman.Handler{Transport: dial},
		server:        &protocol.ServerSpec{Destination: net.TCPDestination(net.LocalHostIP, 443)},
		paddingScheme: scheme,
		authPadding:   getPadding0Size(scheme),
		authHash:      sha256.Sum256([]byte(testPassword)),
		sessions:      make(map[uint64]*session),
	}
}

// echoDispatcher sends every stream its own uplink back.
type echoDispatcher struct{}

func (echoDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return newTestLink(), nil
}

func (echoDispatcher) DispatchLink(context.Context, net.Destination, *buf.Link) error {
	return nil
}

func serveEcho(conn net.Conn) {
	defer conn.Close()
	s := &Server{
		policyManager: new(policy.Instance),
		users: map[[32]byte]*protocol.MemoryUser{
			sha256.Sum256([]byte(testPassword)): {Account: &MemoryAccount{Password: testPassword}},
		},
	}
	ctx := sessionctx.ContextWithInbound(context.Background(), new(sessionctx.Inbound))
	_ = s.Process(ctx, net.Network_TCP, conn, echoDispatcher{})
}

func newRequestContext() (context.Context, context.CancelFunc) {
	ob := &sessionctx.Outbound{Target: net.TCPDestination(net.ParseAddress("example.com"), 443)}
	return context.WithCancel(sessionctx.ContextWithOutbounds(context.Background(), []*sessionctx.Outbound{ob}))
}

// echoRequest runs one request the way the outbound handler does: its context is
// cancelled as soon as Process returns.
func echoRequest(t *testing.T, c *Client, text string) {
	t.Helper()
	ctx, cancel := newRequestContext()
	defer cancel()
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	result := make(chan error, 1)
	go func() {
		result <- c.Process(ctx, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
	}()

	if err := uplinkWriter.WriteMultiBuffer(buf.MergeBytes(nil, []byte(text))); err != nil {
		t.Fatal(err)
	}
	got, err := downlinkReader.ReadMultiBuffer()
	if err != nil || got.String() != text {
		t.Fatalf("got %q, %v back, want %q", got.String(), err, text)
	}
	buf.ReleaseMulti(got)
	if err := uplinkWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("Process: %v", err)
	}
}

// A pooled session outlives the request that dialed it, whose context the
// outbound handler cancels when Process returns. The transport here ends its
// connection with the dial context, as gRPC does, so dialing with the request's
// own context would cost every request a new connection.
func TestSessionOutlivesTheRequestThatDialedIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials int
		c := newDialingTestClient(func(ctx context.Context) (stat.Connection, error) {
			dials++
			conn, peer := stdnet.Pipe()
			context.AfterFunc(ctx, func() { conn.Close() })
			go serveEcho(peer)
			return conn, nil
		})
		defer c.Close()

		for _, text := range []string{"first", "second", "third"} {
			echoRequest(t, c, text)
			synctest.Wait()
		}
		if dials != 1 {
			t.Errorf("dialed %d times for three consecutive requests, want 1", dials)
		}
	})
}

// The request can still give up on its own dial, even at the moment it succeeds.
func TestRequestCancelAbortsItsDial(t *testing.T) {
	for _, succeeds := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancelRequest := newRequestContext()
			conn, peer := stdnet.Pipe()
			c := newDialingTestClient(func(dialCtx context.Context) (stat.Connection, error) {
				cancelRequest()
				<-dialCtx.Done()
				if succeeds {
					return conn, nil
				}
				return nil, dialCtx.Err()
			})
			defer c.Close()

			if err := c.Process(ctx, newTestLink()); err == nil {
				t.Errorf("succeeds=%t: Process succeeded for a cancelled request", succeeds)
			}
			if len(c.sessions) != 0 {
				t.Errorf("succeeds=%t: %d sessions left behind", succeeds, len(c.sessions))
			}
			if succeeds {
				if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("the connection dialed for a cancelled request is still open: %v", err)
				}
			}
			conn.Close()
		})
	}
}
