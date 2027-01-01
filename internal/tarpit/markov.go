package tarpit

import (
	"math/rand"
	"strings"
)

// defaultCorpus is an embedded technical prose seed for zero-dependency Markov generation.
const defaultCorpus = `The gateway routes incoming requests through the regional cluster manifest before updating session metadata. Each adapter validates the schema version and forwards the snapshot payload to the downstream registry pipeline. When telemetry reports elevated latency across replica nodes, the resolver drains stale connections and rotates the archive index. Service operators configure retry windows, circuit breakers, and routing tables inside the control plane manifest. Automated audits inspect the ledger entries, verify cryptographic signatures on every artifact, and record anomalies inside the rolling event buffer.`

// MarkovChain is a read-only order-2 word-level chain safe for concurrent use.
type MarkovChain struct {
	table map[[2]string][]string
	keys  [][2]string
}

var defaultChain = newMarkovChain(defaultCorpus)

func newMarkovChain(corpus string) *MarkovChain {
	toks := strings.Fields(corpus)
	mc := &MarkovChain{table: make(map[[2]string][]string)}
	for i := 0; i+2 < len(toks); i++ {
		k := [2]string{toks[i], toks[i+1]}
		if _, ok := mc.table[k]; !ok {
			mc.keys = append(mc.keys, k)
		}
		mc.table[k] = append(mc.table[k], toks[i+2])
	}
	return mc
}

// Generate returns a deterministic n-word paragraph using the supplied rng.
func (m *MarkovChain) Generate(rng *rand.Rand, n int) string {
	if len(m.keys) == 0 || n <= 0 {
		return ""
	}
	k := m.keys[rng.Intn(len(m.keys))]
	out := make([]string, 0, n)
	out = append(out, k[0], k[1])
	for len(out) < n {
		nexts := m.table[k]
		if len(nexts) == 0 {
			k = m.keys[rng.Intn(len(m.keys))]
			out = append(out, k[0], k[1])
			continue
		}
		w := nexts[rng.Intn(len(nexts))]
		out = append(out, w)
		k = [2]string{k[1], w}
	}
	return strings.Join(out[:n], " ")
}
