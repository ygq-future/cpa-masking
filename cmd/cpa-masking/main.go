package main

// main keeps the package loadable without cgo; the exported plugin ABI lives
// in main_cgo.go.
func main() {}
