//go:build !windows

// Package winhello has Windows Hello make sure that the user is there.
package winhello

import "errors"

// ErrUnavailable reports that Windows Hello is not set up, or not now.
var ErrUnavailable = errors.New("there is no Windows Hello here")

// Available reports whether Windows Hello can be asked, or why not.
func Available() error { return ErrUnavailable }

// Verify has Windows Hello ask the user, showing message.
func Verify(string) error { return ErrUnavailable }
