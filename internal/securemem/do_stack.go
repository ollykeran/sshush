//go:build !(goexperiment.runtimesecret && linux && (amd64 || arm64))

package securemem

import (
	"runtime"
	"sync"
)

const secretRuntime = false

// Without runtime/secret, Do's work runs on worker goroutines whose stacks
// do not move. A goroutine's stack is copied, and the old one freed with what
// was on it, when it grows, and at a garbage collection when it uses less than
// a quarter of it. A worker grows its stack to workerStack at start, so the
// work does not grow it, and holds a frame of a quarter of that for as long as
// it lives, so it is never shrunk. After each piece of work it zeroes the
// stack the work used.
const (
	workerStack = 256 << 10
	hold        = workerStack/4 + 4<<10
	burnSize    = 96 << 10 // the most the work may use: workerStack less hold, with room to spare
)

type job struct {
	f    func()
	done chan any // f's panic, or nil
}

var (
	jobs     chan job
	startJob sync.Once
)

func do(f func()) {
	startJob.Do(func() {
		jobs = make(chan job)
		for range max(2, runtime.GOMAXPROCS(0)) {
			go worker()
		}
	})
	j := job{f: f, done: make(chan any, 1)}
	jobs <- j
	if p := <-j.done; p != nil {
		panic(p)
	}
}

func worker() {
	grow(workerStack / 2 / 1024)
	serve()
}

// serve is the worker's loop, under a frame big enough that the stack is never
// shrunk.
//
//go:noinline
func serve() {
	var frame [hold]byte
	for j := range jobs {
		run(j)
		burn()
	}
	runtime.KeepAlive(&frame)
}

//go:noinline
func run(j job) {
	defer func() { j.done <- recover() }()
	j.f()
}

// grow uses depth kilobytes of stack, so the runtime makes it at least that.
//
//go:noinline
func grow(depth int) byte {
	var b [1024]byte
	if depth > 0 {
		b[0] = grow(depth - 1)
	}
	return b[0]
}

// burn zeroes the burnSize bytes of stack below its caller, where the work's
// frames were.
//
//go:noinline
func burn() {
	var b [burnSize]byte
	clear(b[:])
	runtime.KeepAlive(&b)
}
