package bridge

import "testing"

func TestMux_refusesToSendTooLongAFrame(t *testing.T) {
	m := muxPair(t, echo)
	if err := m.send(frame{kind: frameData, id: 99, payload: make([]byte, muxMaxPayload+1)}); err == nil {
		t.Error("it was sent")
	}
	if m.isClosed() {
		t.Error("the mux closed")
	}
}
