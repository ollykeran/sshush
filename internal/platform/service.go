package platform

import "errors"

// ErrElevationDeclined reports that the user said no to running something as
// administrator.
var ErrElevationDeclined = errors.New("not allowed to run as administrator")

// ServiceState is how a Windows service stands.
type ServiceState struct {
	Exists  bool
	Running bool // or on its way up
	// Automatic reports that Windows starts it by itself.
	Automatic bool
}
