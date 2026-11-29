package transport

// maxAncestors is how far up Ancestors looks.
const maxAncestors = 6

// Ancestors is the paths of the programs of the process that started pid, the
// one that started that, and so on, nearest first. It ends at one that has
// gone or cannot be looked at. A process can arrange to have been started by
// another, so it is for showing the user, and no proof.
func Ancestors(pid uint32) []string {
	if pid == 0 {
		return nil
	}
	parent := parentLookup()
	var out []string
	for range maxAncestors {
		if pid = parent(pid); pid <= 1 {
			break
		}
		exe := processExe(pid)
		if exe == "" {
			break
		}
		out = append(out, exe)
	}
	return out
}
