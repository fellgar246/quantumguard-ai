// Package main contains synthetic import evidence for the local scanner fixture.
package main

import (
	"crypto/md5"
	"crypto/rsa"
)

var (
	_ = md5.Size
	_ rsa.PublicKey
)

func main() {}
