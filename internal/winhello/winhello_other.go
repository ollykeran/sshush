//go:build !windows

// Package winhello has Windows Hello make sure that the user is there, and
// Windows keep keys that only they, on this PC, can use.
package winhello

import "errors"

// ErrUnavailable reports that Windows Hello is not set up, or not now.
var ErrUnavailable = errors.New("there is no Windows Hello here")

// Available reports whether Windows Hello can be asked, or why not.
func Available() error { return ErrUnavailable }

// KeyAvailable reports whether Windows Hello can keep keys, or why not.
func KeyAvailable() error { return ErrUnavailable }

// CreateKey makes the key called name.
func CreateKey(string) error { return ErrUnavailable }

// Sign signs challenge with the key called name.
func Sign(string, []byte) ([]byte, error) { return nil, ErrUnavailable }

// DeleteKey deletes the key called name.
func DeleteKey(string) error { return ErrUnavailable }

// TPMAvailable reports whether there is a TPM to keep keys, or why not.
func TPMAvailable() error { return ErrUnavailable }

// TPMSeal encrypts secret with a new TPM key called name.
func TPMSeal(string, []byte) ([]byte, error) { return nil, ErrUnavailable }

// TPMOpen decrypts what TPMSeal made.
func TPMOpen(string, []byte) ([]byte, error) { return nil, ErrUnavailable }

// TPMDelete deletes the TPM key called name.
func TPMDelete(string) error { return ErrUnavailable }

// Protect encrypts secret for the signed-in user.
func Protect([]byte, []byte) ([]byte, error) { return nil, ErrUnavailable }

// Unprotect decrypts what Protect made.
func Unprotect([]byte, []byte) ([]byte, error) { return nil, ErrUnavailable }

// Verify has Windows Hello ask the user, showing message.
func Verify(string) error { return ErrUnavailable }
