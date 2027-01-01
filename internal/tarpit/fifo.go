package tarpit

import (
	"container/list"
	"sync"
	"time"
)

// DripTask represents one chunk-send step managed by the shared O(1) FIFO queue.
type DripTask struct {
	sendNext time.Time
	step     func() (keepGoing bool)
}

// DripQueue drives fixed-interval tarpit streams from a single goroutine and FIFO list,
// avoiding one time.Timer per active stream at high concurrency (Endlessh pattern).
type DripQueue struct {
	interval time.Duration
	mu       sync.Mutex
	q        *list.List
	stop     chan struct{}
	once     sync.Once
}

func NewDripQueue(interval time.Duration) *DripQueue {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	dq := &DripQueue{
		interval: interval,
		q:        list.New(),
		stop:     make(chan struct{}),
	}
	go dq.run()
	return dq
}

func (d *DripQueue) Enqueue(step func() bool) {
	d.mu.Lock()
	d.q.PushBack(&DripTask{
		sendNext: time.Now().Add(d.interval),
		step:     step,
	})
	d.mu.Unlock()
}

func (d *DripQueue) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.q.Len()
}

func (d *DripQueue) Close() {
	d.once.Do(func() { close(d.stop) })
}

func (d *DripQueue) run() {
	ticker := time.NewTicker(max(d.interval/4, 10*time.Millisecond))
	defer ticker.Stop()
	for {
		select {
		case <-d.stop:
			return
		case now := <-ticker.C:
			for {
				d.mu.Lock()
				front := d.q.Front()
				if front == nil {
					d.mu.Unlock()
					break
				}
				task := front.Value.(*DripTask)
				if now.Before(task.sendNext) {
					d.mu.Unlock()
					break
				}
				d.q.Remove(front)
				d.mu.Unlock()

				if task.step() {
					task.sendNext = time.Now().Add(d.interval)
					d.mu.Lock()
					d.q.PushBack(task)
					d.mu.Unlock()
				}
			}
		}
	}
}
