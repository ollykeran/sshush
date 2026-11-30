package platform

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceStopWait is how long DisableService waits for the service to stop.
const serviceStopWait = 10 * time.Second

// QueryService returns how the Windows service called name stands. It asks for
// no more rights than any user has; see WindowsServiceRunning.
func QueryService(name string) (ServiceState, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return ServiceState{}, err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return ServiceState{}, err
	}
	defer windows.CloseServiceHandle(manager)
	h, err := windows.OpenService(manager, namePtr, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ServiceState{}, nil
	}
	if err != nil {
		return ServiceState{}, err
	}
	service := &mgr.Service{Name: name, Handle: h}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return ServiceState{}, err
	}
	config, err := service.Config()
	if err != nil {
		return ServiceState{}, err
	}
	return ServiceState{
		Exists:    true,
		Running:   status.State == svc.Running || status.State == svc.StartPending,
		Automatic: config.StartType == mgr.StartAutomatic,
	}, nil
}

// DisableService keeps Windows from starting the service called name again,
// and stops it. Only an administrator may.
func DisableService(name string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if err != nil {
		return err
	}
	defer service.Close()
	// Only the start type: mgr's UpdateConfig would write back everything else.
	err = windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_DISABLED,
		windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("disable the %s service: %w", name, err)
	}
	status, err := service.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stop the %s service: %w", name, err)
	}
	for deadline := time.Now().Add(serviceStopWait); status.State != svc.Stopped; {
		if time.Now().After(deadline) {
			return fmt.Errorf("the %s service did not stop within %s", name, serviceStopWait)
		}
		time.Sleep(50 * time.Millisecond)
		if status, err = service.Query(); err != nil {
			return err
		}
	}
	return nil
}
