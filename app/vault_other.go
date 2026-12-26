//go:build !windows

package app

func dpapi([]byte, string, bool) ([]byte, error) { return nil, errLocked }
