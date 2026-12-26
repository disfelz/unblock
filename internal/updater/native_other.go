//go:build !windows

package updater

func supported() bool                                { return false }
func authentic(string) bool                          { return false }
func lockInstall(string) (func(), error)             { return nil, invalid }
func parentWait(uint32) (func() bool, func(), error) { return nil, nil, invalid }
func replaceFile(string, string) error               { return invalid }
