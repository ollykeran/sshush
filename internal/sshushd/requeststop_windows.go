package sshushd

// RequestStop asks the sshushd that is the process pid to shut down, without
// waiting for it or needing its pidfile. It fails if pid is no sshushd.
func RequestStop(pid int) error { return requestStop(pid) }
