// Package schema embeds the JSON Schema of the collector's detailed
// artifact, which the collector checks its output against when it emits, the
// methods for its access-posture file, the schema of its config, which the
// SDK checks the config against before Run, and its trace map, which the SDK
// writes into the build file of every pack.
package schema

import (
	_ "embed"
	"encoding/json"
)

// Artifact is the schema in v1.0.0.json.
//
//go:embed v1.0.0.json
var Artifact []byte

// methods is methods.json. It holds one plain sentence for each field of the
// evidencepack/access-posture@v1 file that the collector writes, on how it
// measures it.
//
//go:embed methods.json
var methods []byte

// Methods returns the sentences in methods.json for
// componentsdk.CollectorSpec.Methods. The SDK writes each one as the
// x-epack-method of its field in the SDK's own
// evidencepack/access-posture@v1 schema.
func Methods() map[string]map[string]string {
	var byField map[string]string
	if err := json.Unmarshal(methods, &byField); err != nil {
		panic("docs/schema/methods.json: " + err.Error())
	}
	return map[string]map[string]string{"evidencepack/access-posture@v1": byField}
}

// Levels is levels.json. It describes the trust, audit, and internal levels
// and the permission groups each one needs. --describe prints it in the
// collector's manifest.
//
//go:embed levels.json
var Levels []byte

// Config is the schema in config.json, which the SDK checks the collector's
// config against before Run.
//
//go:embed config.json
var Config []byte

// TraceMap is the map in trace-map.json, which links each field of the
// artifact to the calls and the code behind it. `make trace-map` rewrites it.
//
//go:embed trace-map.json
var TraceMap []byte
