package agent

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/version"
)

// Endpoint is a place the agent can be reached at.
type Endpoint struct {
	Via     string `json:"via"` // a Via constant
	Address string `json:"address,omitempty"`
}

// Info is what the running agent says of itself.
type Info struct {
	Version   string     `json:"version"`
	PID       int        `json:"pid"`
	Started   time.Time  `json:"started"`
	Endpoints []Endpoint `json:"endpoints"`
	// Signed is how many signatures it has made since midnight, or since it
	// started when that was later.
	Signed int `json:"signed_today"`
	// Distros is the WSL distros that have asked something of it, and when
	// each last did.
	Distros map[string]time.Time `json:"distros,omitempty"`
	// Memory is how it keeps secrets in memory; nil from one before there
	// was this.
	Memory *securemem.Info `json:"memory,omitempty"`
}

// maxDistros bounds what is kept: a client can call its distro anything.
const maxDistros = 32

const dayLayout = "2006-01-02"

// infoKeeper is what a [Hub] keeps for [Info].
type infoKeeper struct {
	mu        sync.Mutex
	started   time.Time
	endpoints []Endpoint
	day       string // the day signed is of
	signed    int
	distros   map[string]time.Time
}

// Serving notes that the agent can be reached at e.
func (h *Hub) Serving(e Endpoint) {
	if h == nil {
		return
	}
	h.info.mu.Lock()
	defer h.info.mu.Unlock()
	if !slices.Contains(h.info.endpoints, e) {
		h.info.endpoints = append(h.info.endpoints, e)
	}
}

// signedOne counts a signature made at now.
func (h *Hub) signedOne(now time.Time) {
	if h == nil {
		return
	}
	h.info.mu.Lock()
	defer h.info.mu.Unlock()
	if day := now.Format(dayLayout); day != h.info.day {
		h.info.day, h.info.signed = day, 0
	}
	h.info.signed++
}

// saw notes a request from c.
func (h *Hub) saw(c Client, now time.Time) {
	if h == nil || c.Via != ViaWSL || c.Remote == "" {
		return
	}
	h.info.mu.Lock()
	defer h.info.mu.Unlock()
	if h.info.distros == nil {
		h.info.distros = map[string]time.Time{}
	}
	if _, known := h.info.distros[c.Remote]; known || len(h.info.distros) < maxDistros {
		h.info.distros[c.Remote] = now
	}
}

// Info is what there is to say at now.
func (h *Hub) Info(now time.Time) Info {
	h.info.mu.Lock()
	defer h.info.mu.Unlock()
	i := Info{Version: version.Version, PID: os.Getpid(), Started: h.info.started,
		Endpoints: slices.Clone(h.info.endpoints), Distros: maps.Clone(h.info.distros)}
	if i.Endpoints == nil {
		i.Endpoints = []Endpoint{}
	}
	m := securemem.Status()
	i.Memory = &m
	if h.info.day == now.Format(dayLayout) {
		i.Signed = h.info.signed
	}
	return i
}

// Info asks the agent about itself. One from before there was this reports
// [ErrOpUnknown] or [ErrOpUnsupported].
func (s *Session) Info() (Info, error) {
	var i Info
	err := s.jsonOp(OpInfo, nil, &i)
	return i, err
}

// infoOp answers [OpInfo], for those [OpEvents] is for.
func (a *loggingAgent) infoOp() []byte {
	if !a.frontEnd() {
		return EncodeOpResponse(StatusRefused, nil)
	}
	data, err := json.Marshal(a.hub.Info(time.Now()))
	if err != nil {
		return EncodeOpResponse(StatusInternal, nil)
	}
	return EncodeOpResponse(StatusOK, data)
}
