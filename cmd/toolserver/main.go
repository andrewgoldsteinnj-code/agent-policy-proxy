// Command toolserver serves the sample tools over gRPC.
package main

import (
	"flag"
	"log"
	"net"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/proxy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/tools"
	"google.golang.org/grpc"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:9101", "address to serve on")
	flag.Parse()

	srv, err := tools.NewServer(tools.SampleCorpus())
	if err != nil {
		log.Fatal(err)
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(proxy.MaxMsgBytes))
	toolcallv1.RegisterToolServiceServer(g, srv)
	log.Printf("sample tool server on %s", lis.Addr())
	log.Fatal(g.Serve(lis))
}
