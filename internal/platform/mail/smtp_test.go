package mail

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSMTPHonorsCancellationWhileServerStalls(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		var buffer [1]byte
		_, _ = connection.Read(buffer[:])
	}()
	sender, err := NewSMTP(listener.Addr().String(), "", "", "sender@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := sender.Send(ctx, "recipient@example.test", "Test", "Message"); err == nil {
		t.Fatal("stalled SMTP server unexpectedly succeeded")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("SMTP cancellation exceeded deadline: %s", elapsed)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SMTP connection was not closed on cancellation")
	}
}
