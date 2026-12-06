// Command proxy serves ToolService to agents and forwards to a tool server.
package main

import (
	"flag"
	"log"
	"net"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/proxy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:9100", "address agents connect to")
	upstream := flag.String("upstream", "127.0.0.1:9101", "tool server address")
	flag.Parse()

	// Plaintext gRPC on localhost only for now; mTLS is in NEXT.md.
	conn, err := grpc.NewClient(*upstream,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(proxy.MaxMsgBytes)),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	g := proxy.NewGRPCServer(proxy.New(toolcallv1.NewToolServiceClient(conn), 0))
	log.Printf("policy proxy on %s, upstream %s", lis.Addr(), *upstream)
	log.Fatal(g.Serve(lis))
}
