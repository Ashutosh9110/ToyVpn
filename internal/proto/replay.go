package proto

// windowSize is how far out of order a packet may arrive and still be
// accepted. UDP can reorder; a strict "must be bigger than the last" rule
// would drop good packets.
const windowSize = 64

// replayWindow remembers the highest counter seen plus a bitmap of which of
// the 64 counters below it have arrived. Not safe for concurrent use; the
// Session holds a lock around it.
type replayWindow struct {
	seen bool
	max  uint64
	bits uint64 // bit i set = counter (max - i) already received
}

func (w *replayWindow) check(n uint64) bool {
	if !w.seen || n > w.max {
		return true
	}
	diff := w.max - n
	if diff >= windowSize {
		return false // too old to tell, so refuse
	}
	return w.bits&(1<<diff) == 0
}

func (w *replayWindow) update(n uint64) {
	switch {
	case !w.seen:
		w.seen, w.max, w.bits = true, n, 1
	case n > w.max:
		shift := n - w.max
		if shift >= windowSize {
			w.bits = 0
		} else {
			w.bits <<= shift
		}
		w.bits |= 1
		w.max = n
	default:
		w.bits |= 1 << (w.max - n)
	}
}
