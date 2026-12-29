//go:build js && wasm

// Command playground-wasm is the browser playground's engine. It exposes one
// function, mandatePlayground(mandatesJSON, stepsJSON, now), which returns the
// result as a JSON string. The logic is internal/playground, which is the
// proxy's own mandate package; nothing is re-implemented in JavaScript.
package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/playground"
)

func main() {
	js.Global().Set("mandatePlayground", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 3 {
			return `{"error":"mandatePlayground needs three arguments","rows":[]}`
		}
		out, err := json.Marshal(playground.Run(args[0].String(), args[1].String(), args[2].String()))
		if err != nil {
			return `{"error":"could not encode the result","rows":[]}`
		}
		return string(out)
	}))
	select {} // keep the function callable
}
