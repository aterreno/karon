package main

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "19003"
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"service":"demo-go-svc","go":"%s"}`, runtime.Version())
	})
	fmt.Printf("[demo-go-svc] listening on 127.0.0.1:%s\n", port)
	_ = http.ListenAndServe("127.0.0.1:"+port, nil)
}
