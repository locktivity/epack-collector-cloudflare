package collector

import (
	"github.com/locktivity/epack/componentsdk"
)

// gapLog records each value the collector leaves out of its artifact in the
// run's recorder. The SDK writes the gaps into the collector result, with
// the code componentsdk.Classify gives each error and the call it came from.
// Its methods mark themselves with Recorder.Helper, so each gap's source
// names the line that called them.
type gapLog struct {
	rec *componentsdk.Recorder
}

// notCollected records the value at pointer as left out because of err.
func (l gapLog) notCollected(err error, pointer string, opts ...componentsdk.AdviceOption) {
	l.rec.Helper()
	l.rec.NotCollected(location(pointer), err, opts...)
}

// partial records the rollup at pointer as left out because unmeasured of
// the items it covers could not be read, err being the first failure.
func (l gapLog) partial(pointer string, unmeasured int, err error) {
	l.rec.Helper()
	l.rec.Partial(location(pointer), unmeasured, err)
}

func location(pointer string) componentsdk.Location {
	return componentsdk.Location{Path: artifactPath, Pointer: pointer}
}
