// Command interop is the Go adapter for interop/run.sh.
//
//	interop verify < cases.json   # vector-file shape in, {"name": "code"} out
//	interop sign   < items.json   # {"private_jwks", "items"} in, {"name": "token"} out
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/XORwell/ect-refimpl/go-lang/interop"
)

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "verify" && os.Args[1] != "sign") {
		fmt.Fprintln(os.Stderr, "usage: interop verify|sign < input.json")
		os.Exit(2)
	}
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fail(err)
	}
	var out map[string]string
	if os.Args[1] == "verify" {
		var req interop.VerifyRequest
		if err := json.Unmarshal(in, &req); err != nil {
			fail(err)
		}
		out, err = interop.Verify(req)
	} else {
		var req interop.SignRequest
		if err := json.Unmarshal(in, &req); err != nil {
			fail(err)
		}
		out, err = interop.Sign(req)
	}
	if err != nil {
		fail(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "interop:", err)
	os.Exit(1)
}
