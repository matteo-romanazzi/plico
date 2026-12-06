// agetool encrypts and decrypts with the reference Go age library, using a
// passphrase (scrypt) recipient. It exists so the conformance test can check
// Plico's output against an implementation Plico does not share code with.
//
//	AGE_PASSPHRASE=... agetool dec <in> <out>
//	AGE_PASSPHRASE=... agetool enc <in> <out>
package main

import (
	"fmt"
	"io"
	"os"

	"filippo.io/age"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agetool:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("usage: agetool dec|enc <in> <out>")
	}
	pass := os.Getenv("AGE_PASSPHRASE")
	if pass == "" {
		return fmt.Errorf("AGE_PASSPHRASE is not set")
	}
	in, err := os.Open(os.Args[2])
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(os.Args[3])
	if err != nil {
		return err
	}
	defer out.Close()

	switch os.Args[1] {
	case "dec":
		id, err := age.NewScryptIdentity(pass)
		if err != nil {
			return err
		}
		r, err := age.Decrypt(in, id)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, r)
		return err
	case "enc":
		rec, err := age.NewScryptRecipient(pass)
		if err != nil {
			return err
		}
		w, err := age.Encrypt(out, rec)
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, in); err != nil {
			return err
		}
		return w.Close()
	}
	return fmt.Errorf("unknown mode %q", os.Args[1])
}
