package bridge

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/ollykeran/sshush/internal/agent"
)

// EncodeClientInfo is the preamble "sshush relay --client-info" reads before
// the agent protocol: who the connection is for, as one line of JSON. It is
// trusted as far as the process that starts the relay is, which could speak
// to the agent as itself anyway.
func EncodeClientInfo(c agent.Client) []byte {
	line, err := json.Marshal(c)
	if err != nil || len(line) >= agent.MaxClientInfo {
		line = []byte("{}")
	}
	return append(line, '\n')
}

// ReadClientInfo reads the preamble EncodeClientInfo wrote. What follows it
// must be read from r too, which may have buffered some.
func ReadClientInfo(r *bufio.Reader) (agent.Client, error) {
	var c agent.Client
	var line []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return c, err
		}
		if b == '\n' {
			break
		}
		if line = append(line, b); len(line) > agent.MaxClientInfo {
			return c, fmt.Errorf("bridge: client info longer than %d bytes", agent.MaxClientInfo)
		}
	}
	if err := json.Unmarshal(line, &c); err != nil {
		return c, fmt.Errorf("bridge: client info: %w", err)
	}
	return c, nil
}

// Relay copies between an agent connection and a pair of streams until either
// side is done, and is all "sshush relay" does once it has dialled the agent.
//
// It returns as soon as one direction ends rather than draining the other. The
// agent protocol is strictly request then response on a connection the client
// holds open, so input ending means the client has gone and there is nobody
// left to answer; waiting for the agent to say something more would leave the
// process running for as long as the agent does.
func Relay(agent io.ReadWriter, in io.Reader, out io.Writer) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(agent, in)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(out, agent)
		done <- struct{}{}
	}()
	<-done
}
